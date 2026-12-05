/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_HSAN_WOE_STATIC_H
#define _LINUX_HSAN_WOE_STATIC_H

#include <linux/errno.h>
#include <linux/if_ether.h>
#include <linux/kconfig.h>
#include <linux/types.h>

struct net_device;

struct hsan_woe_ipv4_tuple {
	__be32 src_addr;
	__be32 dst_addr;
	__be16 src_port;
	__be16 dst_port;
};

struct hsan_woe_ipv4_direction {
	struct hsan_woe_ipv4_tuple match;
	struct hsan_woe_ipv4_tuple edit;
	u8 ingress_mac[ETH_ALEN];
	u8 src_mac[ETH_ALEN];
	u8 dst_mac[ETH_ALEN];
};

/* Direction 0 receives on GEMAC2. Direction 1 receives from the WOE STA. */
struct hsan_woe_ipv4_pair {
	u64 cookie;
	struct hsan_woe_ipv4_direction dir[2];
	u16 woe_user;
	u8 pfe_vap;
	u8 tid;
	u8 protocol;
};

/* Bench tuples are AX211 192.168.77.2:sta_port -> GEMAC2 192.0.2.2:42778. */
struct hsan_woe_static_tcp {
	u64 cookie;
	u16 sta_port;
	u16 woe_user;
	u8 pfe_vap;
	u8 tid;
	u8 sta[ETH_ALEN];
	u8 ap[ETH_ALEN];
	u8 lan_host[ETH_ALEN];
	u8 lan_router[ETH_ALEN];
};

#if IS_REACHABLE(CONFIG_HSAN_HBMB_PIE)
int hsan_pie_woe_tx_drained(int (*watchdog_ready)(void *), void *context);
int hsan_pie_woe_flow_add(const struct hsan_woe_ipv4_pair *pair, bool *owned,
			  int (*watchdog_ready)(void *), void *context);
int hsan_pie_woe_flow_remove(u64 cookie, int (*watchdog_ready)(void *), void *context);
int hsan_pie_woe_flow_stats(u64 cookie, unsigned int direction, u64 *packets, u64 *bytes,
			    int (*watchdog_ready)(void *), void *context);
bool hsan_pie_woe_endpoint(const struct net_device *dev);
int hsan_pie_woe_tcp_ready(void);
/* A true result reserves the cookie until hardware has been retired, even on error. */
int hsan_pie_woe_tcp_add(const struct hsan_woe_ipv4_pair *pair, bool *retirement_required,
			 int (*watchdog_ready)(void *), void *context);
/* Returns cumulative NAPT frames and hardware octets for one direction. */
int hsan_pie_woe_tcp_stats(u64 cookie, unsigned int direction, u64 *packets, u64 *bytes,
			   int (*watchdog_ready)(void *), void *context);
int hsan_pie_woe_static_tcp_add(const struct hsan_woe_static_tcp *flow,
				int (*watchdog_ready)(void *), void *context);
int hsan_pie_woe_static_tcp_remove(u64 cookie, int (*watchdog_ready)(void *), void *context);
/* Call only after this cookie has passed the station DMA retirement and canary. */
int hsan_pie_woe_static_tcp_finalize(u64 cookie, int (*watchdog_ready)(void *), void *context);
#else
static inline int hsan_pie_woe_tx_drained(int (*watchdog_ready)(void *), void *context)
{
	return -ENODEV;
}

static inline int hsan_pie_woe_flow_add(const struct hsan_woe_ipv4_pair *pair, bool *owned,
				       int (*watchdog_ready)(void *), void *context)
{
	*owned = false;
	return -ENODEV;
}

static inline int hsan_pie_woe_flow_remove(u64 cookie, int (*watchdog_ready)(void *),
					  void *context)
{
	return -ENODEV;
}

static inline int hsan_pie_woe_flow_stats(u64 cookie, unsigned int direction, u64 *packets,
					 u64 *bytes, int (*watchdog_ready)(void *), void *context)
{
	return -ENODEV;
}

static inline bool hsan_pie_woe_endpoint(const struct net_device *dev)
{
	return false;
}

static inline int hsan_pie_woe_tcp_ready(void)
{
	return -ENODEV;
}

static inline int hsan_pie_woe_tcp_add(const struct hsan_woe_ipv4_pair *pair,
				      bool *retirement_required,
				      int (*watchdog_ready)(void *), void *context)
{
	*retirement_required = false;
	return -ENODEV;
}

static inline int hsan_pie_woe_tcp_stats(u64 cookie, unsigned int direction,
					u64 *packets, u64 *bytes,
					int (*watchdog_ready)(void *), void *context)
{
	return -ENODEV;
}

static inline int hsan_pie_woe_static_tcp_add(const struct hsan_woe_static_tcp *flow,
					      int (*watchdog_ready)(void *), void *context)
{
	return -ENODEV;
}

static inline int hsan_pie_woe_static_tcp_remove(u64 cookie,
						 int (*watchdog_ready)(void *), void *context)
{
	return -ENODEV;
}

static inline int hsan_pie_woe_static_tcp_finalize(u64 cookie,
						   int (*watchdog_ready)(void *), void *context)
{
	return -ENODEV;
}
#endif

#endif
