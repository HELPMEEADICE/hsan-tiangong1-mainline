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

/* All operations run in process context with hsan_ft.lock held. */
struct hsan_ft_backend {
	/* Stable device ownership test. Link and peer eligibility belong in add. */
	bool (*supports)(void *priv, const struct net_device *dev);
	/* On partial failure, return a handle for any hardware still owned. */
	int (*add)(void *priv, const struct hsan_flow_ipv4_rule *rule,
		   struct net_device *ingress, struct net_device *egress,
		   struct hsan_ft_hw_flow **hw);
	/* Success means invalidation and drain are complete. Failure keeps hw live. */
	int (*remove)(void *priv, struct hsan_ft_hw_flow *hw);
	/* Return per-direction forwarding deltas since the last successful call. */
	int (*stats)(void *priv, struct hsan_ft_hw_flow *hw,
		     struct hsan_ft_stats *stats);
};

struct hsan_ft {
	struct mutex lock;
	struct list_head flows;
	const struct hsan_ft_backend *backend;
	void *priv;
	unsigned int pending_removals;
};

int hsan_ft_init(struct hsan_ft *ft, const struct hsan_ft_backend *backend,
		 void *priv);
int hsan_ft_setup_tc(struct hsan_ft *ft, struct net_device *dev,
		     enum tc_setup_type type, void *type_data);
/* Freeze device/peer admission before flushing, then keep it frozen on error. */
int hsan_ft_flush(struct hsan_ft *ft, const struct net_device *dev);

#endif
