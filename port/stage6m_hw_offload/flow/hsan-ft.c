// SPDX-License-Identifier: GPL-2.0-only
#include <linux/etherdevice.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/xarray.h>
#include <net/flow_offload.h>
#include <net/netfilter/nf_flow_table.h>

#include "hsan-flow-rule.h"
#include "hsan-ft.h"

struct hsan_ft_binding {
	struct hsan_ft *ft;
	struct flow_block *block;
	struct net_device *ingress;
	struct xarray cookies;
};

struct hsan_ft_pair;

struct hsan_ft_direction {
	struct hsan_ft_pair *pair;
	struct hsan_ft_binding *binding;
	unsigned long cookie;
	struct net_device *ingress;
	struct net_device *egress;
	struct hsan_flow_ipv4_rule rule;
	unsigned long lastused;
};

struct hsan_ft_pair {
	struct list_head list;
	struct flow_block *block;
	struct hsan_ft_hw_flow *hw;
	unsigned int count;
	struct hsan_ft_direction dirs[2];
};

int hsan_ft_init(struct hsan_ft *ft, const struct hsan_ft_backend *backend,
		 void *priv)
{
	if (!backend || !backend->ready || !backend->supports || !backend->admit ||
	    !backend->add_pair || !backend->remove_pair || !backend->stats)
		return -EINVAL;

	mutex_init(&ft->lock);
	INIT_LIST_HEAD(&ft->pairs);
	ft->backend = backend;
	ft->priv = priv;
	ft->pending_removals = 0;
	return 0;
}

static void hsan_ft_free_pair(struct hsan_ft_pair *pair)
{
	unsigned int i;

	list_del(&pair->list);
	for (i = 0; i < pair->count; i++) {
		dev_put(pair->dirs[i].egress);
		dev_put(pair->dirs[i].ingress);
	}
	kfree(pair);
}

static int hsan_ft_remove(struct hsan_ft *ft, struct hsan_ft_pair *pair)
{
	bool attached = pair->block;
	unsigned int i;
	int err;

	if (attached) {
		/* Netfilter can free its cookies and the block even after failure. */
		for (i = 0; i < pair->count; i++) {
			struct hsan_ft_direction *dir = &pair->dirs[i];

			xa_erase(&dir->binding->cookies, dir->cookie);
			dir->binding = NULL;
		}
		pair->block = NULL;
		if (pair->hw)
			ft->pending_removals++;
	}

	if (pair->hw) {
		err = ft->backend->remove_pair(ft->priv, pair->hw);
		if (err) {
			if (attached)
				netdev_err(pair->dirs[0].ingress,
					   "flowtable pair retirement pending: %d\n", err);
			return err;
		}
		ft->pending_removals--;
	}

	hsan_ft_free_pair(pair);
	return 0;
}

static int hsan_ft_flush_locked(struct hsan_ft *ft,
				struct hsan_ft_binding *binding,
				const struct net_device *dev)
{
	struct hsan_ft_pair *pair, *next;
	int ret = 0;
	int err;

	list_for_each_entry_safe(pair, next, &ft->pairs, list) {
		if (binding && pair->dirs[0].binding != binding &&
		    pair->dirs[1].binding != binding)
			continue;
		if (dev && pair->dirs[0].ingress != dev && pair->dirs[0].egress != dev)
			continue;
		err = hsan_ft_remove(ft, pair);
		if (err && !ret)
			ret = err;
	}
	return ret;
}

int hsan_ft_flush(struct hsan_ft *ft, const struct net_device *dev)
{
	int err;

	mutex_lock(&ft->lock);
	err = hsan_ft_flush_locked(ft, NULL, dev);
	mutex_unlock(&ft->lock);
	return err;
}

int hsan_ft_quiesce(struct hsan_ft *ft, struct net_device *dev)
{
	int err;

	if (!dev)
		return -EINVAL;
	err = hsan_ft_flush(ft, dev);
	/* This waits for hardware workqueue callbacks, which also take ft->lock. */
	nf_flow_table_cleanup(dev);
	return err;
}

static bool hsan_ft_rule_equal(const struct hsan_flow_ipv4_rule *left,
			       const struct hsan_flow_ipv4_rule *right)
{
	return left->protocol == right->protocol && left->nat == right->nat &&
	       left->ingress_ifindex == right->ingress_ifindex &&
	       left->egress_ifindex == right->egress_ifindex &&
	       !memcmp(&left->match, &right->match, sizeof(left->match)) &&
	       !memcmp(&left->edit, &right->edit, sizeof(left->edit)) &&
	       ether_addr_equal(left->src_mac, right->src_mac) &&
	       ether_addr_equal(left->dst_mac, right->dst_mac);
}

static bool hsan_ft_tuple_reverse(const struct hsan_flow_ipv4_tuple *a,
				  const struct hsan_flow_ipv4_tuple *b)
{
	return a->src_addr == b->dst_addr && a->src_port == b->dst_port &&
	       a->dst_addr == b->src_addr && a->dst_port == b->src_port;
}

static struct hsan_ft_pair *
hsan_ft_find_reverse(const struct hsan_ft_binding *binding,
		     const struct hsan_flow_ipv4_rule *rule, const struct net_device *egress)
{
	struct hsan_ft_pair *pair;

	list_for_each_entry(pair, &binding->ft->pairs, list) {
		const struct hsan_ft_direction *first = &pair->dirs[0];

		if (pair->block == binding->block && pair->count == 1 &&
		    first->ingress == egress && first->egress == binding->ingress &&
		    first->rule.protocol == rule->protocol &&
		    hsan_ft_tuple_reverse(&first->rule.match, &rule->edit) &&
		    hsan_ft_tuple_reverse(&first->rule.edit, &rule->match))
			return pair;
	}
	return NULL;
}

static int hsan_ft_prepare(struct hsan_ft_binding *binding,
			   const struct flow_rule *rule,
			   struct hsan_flow_ipv4_rule *decoded,
			   struct net_device **egress)
{
	struct hsan_ft *ft = binding->ft;
	int err;

	if (!rule)
		return -EINVAL;
	err = hsan_flow_decode_ipv4(rule, binding->ingress, decoded);
	if (err)
		return err;

	*egress = rule->action.entries[rule->action.num_entries - 1].dev;
	if (!ft->backend->supports(ft->priv, *egress))
		return -EOPNOTSUPP;
	if (!netif_running(binding->ingress) || !netif_running(*egress) ||
	    !netif_carrier_ok(binding->ingress) || !netif_carrier_ok(*egress))
		return -ENETDOWN;
	if (!ft->backend->ready(ft->priv))
		return -EOPNOTSUPP;
	if (!ft->backend->admit(ft->priv, binding->ingress, *egress))
		return -EBUSY;
	return 0;
}

static int hsan_ft_add_direction(struct hsan_ft_pair *pair,
				 struct hsan_ft_binding *binding, unsigned long cookie,
				 const struct hsan_flow_ipv4_rule *rule,
				 struct net_device *egress)
{
	struct hsan_ft_direction *dir = &pair->dirs[pair->count];
	int err;

	err = xa_insert(&binding->cookies, cookie, dir, GFP_KERNEL);
	if (err)
		return err;
	dir->pair = pair;
	dir->binding = binding;
	dir->cookie = cookie;
	dir->ingress = binding->ingress;
	dir->egress = egress;
	dir->rule = *rule;
	dev_hold(dir->ingress);
	dev_hold(dir->egress);
	pair->count++;
	return 0;
}

static int hsan_ft_install(struct hsan_ft *ft, struct hsan_ft_pair *pair)
{
	struct hsan_ft_path paths[2];
	unsigned int i;
	int err;

	for (i = 0; i < ARRAY_SIZE(paths); i++) {
		paths[i].rule = &pair->dirs[i].rule;
		paths[i].ingress = pair->dirs[i].ingress;
		paths[i].egress = pair->dirs[i].egress;
	}
	err = ft->backend->add_pair(ft->priv, paths, &pair->hw);
	if (!err && pair->hw)
		return 0;

	hsan_ft_remove(ft, pair);
	return err ?: -EIO;
}

static int hsan_ft_replace(struct hsan_ft_binding *binding,
			   struct flow_cls_offload *cls,
			   struct hsan_ft_direction *old)
{
	struct hsan_flow_ipv4_rule decoded;
	struct hsan_ft *ft = binding->ft;
	struct hsan_ft_pair *pair;
	struct net_device *egress;
	int err, remove_err;

	err = hsan_ft_prepare(binding, cls->rule, &decoded, &egress);
	if (old) {
		if (!err && old->egress == egress && hsan_ft_rule_equal(&old->rule, &decoded))
			return old->pair->hw ? 0 : -EAGAIN;
		remove_err = hsan_ft_remove(ft, old->pair);
		if (remove_err)
			return remove_err;
	}
	if (err)
		return err;
	if (ft->pending_removals)
		return -EBUSY;

	pair = hsan_ft_find_reverse(binding, &decoded, egress);
	if (!pair) {
		pair = kzalloc(sizeof(*pair), GFP_KERNEL);
		if (!pair)
			return -ENOMEM;
		pair->block = binding->block;
		list_add_tail(&pair->list, &ft->pairs);
	}

	err = hsan_ft_add_direction(pair, binding, cls->cookie, &decoded, egress);
	if (err) {
		if (!pair->count)
			hsan_ft_free_pair(pair);
		return err;
	}
	/* Netfilter counts any successful callback as hardware offload. */
	if (pair->count == 1)
		return -EAGAIN;
	return hsan_ft_install(ft, pair);
}

static int hsan_ft_stats(struct hsan_ft *ft, struct hsan_ft_direction *dir,
			 struct flow_cls_offload *cls)
{
	struct hsan_ft_stats delta = {};
	struct hsan_ft_pair *pair = dir->pair;
	int err;

	if (!pair->hw)
		return -ENOENT;
	err = ft->backend->stats(ft->priv, pair->hw, dir - pair->dirs, &delta);
	if (err)
		return err;
	if (delta.packets)
		dir->lastused = jiffies;
	flow_stats_update(&cls->stats, delta.bytes, delta.packets, delta.drops,
			  dir->lastused, FLOW_ACTION_HW_STATS_DELAYED);
	return 0;
}

static int hsan_ft_cb(enum tc_setup_type type, void *type_data, void *priv)
{
	struct hsan_ft_binding *binding = priv;
	struct flow_cls_offload *cls = type_data;
	struct hsan_ft *ft = binding->ft;
	struct hsan_ft_direction *dir;
	int err;

	if (type != TC_SETUP_CLSFLOWER)
		return -EOPNOTSUPP;

	mutex_lock(&ft->lock);
	dir = xa_load(&binding->cookies, cls->cookie);
	switch (cls->command) {
	case FLOW_CLS_REPLACE:
		err = hsan_ft_replace(binding, cls, dir);
		break;
	case FLOW_CLS_DESTROY:
		err = dir ? hsan_ft_remove(ft, dir->pair) : -ENOENT;
		break;
	case FLOW_CLS_STATS:
		err = dir ? hsan_ft_stats(ft, dir, cls) : -ENOENT;
		break;
	default:
		err = -EOPNOTSUPP;
	}
	mutex_unlock(&ft->lock);
	return err;
}

static void hsan_ft_release_binding(void *priv)
{
	struct hsan_ft_binding *binding = priv;

	xa_destroy(&binding->cookies);
	dev_put(binding->ingress);
	kfree(binding);
}

static int hsan_ft_bind(struct hsan_ft *ft, struct net_device *dev,
			struct flow_block_offload *bo, struct flow_block_cb *cb)
{
	struct hsan_ft_binding *binding;

	if (!ft->backend->supports(ft->priv, dev) || !ft->backend->ready(ft->priv))
		return -EOPNOTSUPP;
	if (cb) {
		flow_block_cb_incref(cb);
		return 0;
	}

	binding = kzalloc(sizeof(*binding), GFP_KERNEL);
	if (!binding)
		return -ENOMEM;
	binding->ft = ft;
	binding->block = bo->block;
	binding->ingress = dev;
	xa_init(&binding->cookies);
	dev_hold(dev);

	cb = flow_block_cb_alloc(hsan_ft_cb, dev, binding, hsan_ft_release_binding);
	if (IS_ERR(cb)) {
		hsan_ft_release_binding(binding);
		return PTR_ERR(cb);
	}
	flow_block_cb_incref(cb);
	flow_block_cb_add(cb, bo);
	return 0;
}

int hsan_ft_setup_tc(struct hsan_ft *ft, struct net_device *dev,
		     enum tc_setup_type type, void *type_data)
{
	struct flow_block_offload *bo = type_data;
	struct flow_block_cb *cb;
	int err;

	if (!ft || !ft->backend || type != TC_SETUP_FT ||
	    bo->binder_type != FLOW_BLOCK_BINDER_TYPE_CLSACT_INGRESS)
		return -EOPNOTSUPP;

	mutex_lock(&ft->lock);
	cb = flow_block_cb_lookup(bo->block, hsan_ft_cb, dev);
	switch (bo->command) {
	case FLOW_BLOCK_BIND:
		err = hsan_ft_bind(ft, dev, bo, cb);
		break;
	case FLOW_BLOCK_UNBIND:
		err = -ENOENT;
		if (!cb)
			break;
		if (!flow_block_cb_decref(cb)) {
			hsan_ft_flush_locked(ft, flow_block_cb_priv(cb), NULL);
			/* The pair no longer references either binding, even on failure. */
			flow_block_cb_remove(cb, bo);
		}
		err = 0;
		break;
	default:
		err = -EOPNOTSUPP;
	}
	mutex_unlock(&ft->lock);
	return err;
}
