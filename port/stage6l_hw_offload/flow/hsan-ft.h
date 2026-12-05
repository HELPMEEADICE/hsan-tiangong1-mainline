/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _HSAN_FT_H
#define _HSAN_FT_H

#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/netdevice.h>

struct hsan_flow_ipv4_rule;
struct hsan_ft_hw_flow;

struct hsan_ft_stats {
	u64 bytes;
	u64 packets;
	u64 drops;
};

struct hsan_ft_path {
	const struct hsan_flow_ipv4_rule *rule;
	struct net_device *ingress;
	struct net_device *egress;
};

/* All operations run with ft->lock held. They must not take RTNL or wiphy locks. */
struct hsan_ft_backend {
	bool (*ready)(void *priv);
	bool (*supports)(void *priv, const struct net_device *dev);
	/* Device-pair admission gate, including teardown or rekey in progress. */
	bool (*admit)(void *priv, const struct net_device *ingress,
		      const struct net_device *egress);
	/* Paths are borrowed. Success requires both directions to be active. */
	/* On error, return a handle if any hardware resource still requires retirement. */
	int (*add_pair)(void *priv, const struct hsan_ft_path paths[2],
			struct hsan_ft_hw_flow **hw);
	/* A failed call must keep the handle, block stale forwarding, and allow retry. */
	int (*remove_pair)(void *priv, struct hsan_ft_hw_flow *hw);
	/* Return deltas for paths[direction] since the last successful read. */
	int (*stats)(void *priv, struct hsan_ft_hw_flow *hw,
		     unsigned int direction, struct hsan_ft_stats *stats);
};

struct hsan_ft {
	struct mutex lock;
	struct list_head pairs;
	const struct hsan_ft_backend *backend;
	void *priv;
	unsigned int pending_removals;
};

int hsan_ft_init(struct hsan_ft *ft, const struct hsan_ft_backend *backend,
		 void *priv);
int hsan_ft_setup_tc(struct hsan_ft *ft, struct net_device *dev,
		     enum tc_setup_type type, void *type_data);
/* Close affected admission before calling either function. Reopen after success. */
int hsan_ft_flush(struct hsan_ft *ft, const struct net_device *dev);
/* Also tear down Netfilter's software flowtable entries for this device. */
int hsan_ft_quiesce(struct hsan_ft *ft, struct net_device *dev);

#endif
