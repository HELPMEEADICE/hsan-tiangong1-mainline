// SPDX-License-Identifier: GPL-2.0-only
#include <linux/etherdevice.h>
#include <linux/jiffies.h>
#include <linux/slab.h>
#include <linux/xarray.h>
#include <net/flow_offload.h>

#include "hsan-flow-rule.h"
#include "hsan-ft.h"

struct hsan_ft_binding {
	struct hsan_ft *ft;
	struct net_device *ingress;
	struct xarray cookies;
};

struct hsan_ft_flow {
	struct list_head list;
	struct hsan_ft_binding *binding;
	unsigned long cookie;
	struct net_device *ingress;
	struct net_device *egress;
	struct hsan_flow_ipv4_rule rule;
	struct hsan_ft_hw_flow *hw;
	unsigned long lastused;
};

int hsan_ft_init(struct hsan_ft *ft, const struct hsan_ft_backend *backend,
		 void *priv)
{
	if (!backend || !backend->supports || !backend->add || !backend->remove ||
	    !backend->stats)
		return -EINVAL;

	mutex_init(&ft->lock);
	INIT_LIST_HEAD(&ft->flows);
	ft->backend = backend;
	ft->priv = priv;
	ft->pending_removals = 0;
	return 0;
}

static void hsan_ft_free_flow(struct hsan_ft_flow *flow)
{
	list_del(&flow->list);
	dev_put(flow->egress);
	dev_put(flow->ingress);
	kfree(flow);
}

static int hsan_ft_remove(struct hsan_ft *ft, struct hsan_ft_flow *flow)
{
	bool attached = flow->binding;
	int err;

	if (attached) {
		/* The kernel may release or reuse its cookie despite an error. */
		xa_erase(&flow->binding->cookies, flow->cookie);
		flow->binding = NULL;
		ft->pending_removals++;
	}

	err = ft->backend->remove(ft->priv, flow->hw);
	if (err) {
		if (attached)
			netdev_err(flow->ingress, "flowtable retirement pending: %d\n", err);
		return err;
	}

	ft->pending_removals--;
	hsan_ft_free_flow(flow);
	return 0;
}

static int hsan_ft_flush_locked(struct hsan_ft *ft,
				struct hsan_ft_binding *binding,
				const struct net_device *dev)
{
	struct hsan_ft_flow *flow, *next;
	int ret = 0;
	int err;

	list_for_each_entry_safe(flow, next, &ft->flows, list) {
		if (binding && flow->binding != binding)
			continue;
		if (dev && flow->ingress != dev && flow->egress != dev)
			continue;
		err = hsan_ft_remove(ft, flow);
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
	return 0;
}

static int hsan_ft_replace(struct hsan_ft_binding *binding,
			   struct flow_cls_offload *cls,
			   struct hsan_ft_flow *old)
{
	struct hsan_flow_ipv4_rule decoded;
	struct hsan_ft *ft = binding->ft;
	struct hsan_ft_flow *flow;
	struct net_device *egress;
	int err, remove_err;

	err = hsan_ft_prepare(binding, cls->rule, &decoded, &egress);
	if (old) {
		if (!err && old->egress == egress &&
		    hsan_ft_rule_equal(&old->rule, &decoded))
			return 0;
		remove_err = hsan_ft_remove(ft, old);
		if (remove_err)
			return remove_err;
	}
	if (err)
		return err;
	if (ft->pending_removals)
		return -EBUSY;

	flow = kzalloc(sizeof(*flow), GFP_KERNEL);
	if (!flow)
		return -ENOMEM;
	flow->binding = binding;
	flow->cookie = cls->cookie;
	flow->ingress = binding->ingress;
	flow->egress = egress;
	flow->rule = decoded;
	err = xa_insert(&binding->cookies, flow->cookie, flow, GFP_KERNEL);
	if (err) {
		kfree(flow);
		return err;
	}
	dev_hold(flow->ingress);
	dev_hold(flow->egress);
	list_add_tail(&flow->list, &ft->flows);

	err = ft->backend->add(ft->priv, &flow->rule, flow->ingress, egress,
			       &flow->hw);
	if (flow->hw) {
		if (err)
			hsan_ft_remove(ft, flow);
		return err;
	}

	xa_erase(&binding->cookies, flow->cookie);
	hsan_ft_free_flow(flow);
	return err ?: -EIO;
}

static int hsan_ft_stats(struct hsan_ft *ft, struct hsan_ft_flow *flow,
			 struct flow_cls_offload *cls)
{
	struct hsan_ft_stats delta = {};
	int err;

	err = ft->backend->stats(ft->priv, flow->hw, &delta);
	if (err)
		return err;
	if (delta.packets)
		flow->lastused = jiffies;
	flow_stats_update(&cls->stats, delta.bytes, delta.packets, delta.drops,
			  flow->lastused, FLOW_ACTION_HW_STATS_DELAYED);
	return 0;
}

static int hsan_ft_cb(enum tc_setup_type type, void *type_data, void *priv)
{
	struct hsan_ft_binding *binding = priv;
	struct flow_cls_offload *cls = type_data;
	struct hsan_ft *ft = binding->ft;
	struct hsan_ft_flow *flow;
	int err;

	if (type != TC_SETUP_CLSFLOWER)
		return -EOPNOTSUPP;

	mutex_lock(&ft->lock);
	flow = xa_load(&binding->cookies, cls->cookie);
	switch (cls->command) {
	case FLOW_CLS_REPLACE:
		err = hsan_ft_replace(binding, cls, flow);
		break;
	case FLOW_CLS_DESTROY:
		err = flow ? hsan_ft_remove(ft, flow) : -ENOENT;
		break;
	case FLOW_CLS_STATS:
		err = flow ? hsan_ft_stats(ft, flow, cls) : -ENOENT;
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

	if (cb) {
		flow_block_cb_incref(cb);
		return 0;
	}
	if (!ft->backend->supports(ft->priv, dev))
		return -EOPNOTSUPP;

	binding = kzalloc(sizeof(*binding), GFP_KERNEL);
	if (!binding)
		return -ENOMEM;
	binding->ft = ft;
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
			/* Unlink even on failure. Retained flows no longer use cb_priv. */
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
