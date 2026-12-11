/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_HSAN_WOE_H
#define _LINUX_HSAN_WOE_H

#include <linux/compiler_types.h>
#include <linux/errno.h>
#include <linux/kconfig.h>
#include <linux/netdevice.h>
#include <linux/types.h>

struct device;
struct hsan_woe_tx_peer;
struct net_device;
struct sk_buff;

#define HSAN_WOE_BAND1_PORT	1
#define HSAN_WOE_RX_REASON_ETH	33
#define HSAN_WOE_RX_REASON_NAPT_MISS	74
#define HSAN_WOE_RX_REASON_TCP_CTRL	76
#define HSAN_WOE_RX_REASON_RAW	109

static inline bool hsan_woe_ethernet_reason(u8 reason)
{
	return reason == HSAN_WOE_RX_REASON_ETH || reason == HSAN_WOE_RX_REASON_NAPT_MISS ||
	       reason == HSAN_WOE_RX_REASON_TCP_CTRL;
}

struct hsan_pie_woe_rx {
	u16 woe_user;
	u8 source_port;
	u8 vport;
	u8 chip;
	u8 tid;
	u8 reason;
	u8 flags;
	bool inline_prefix;
};

typedef void (*hsan_pie_woe_receive_t)(void *context, struct sk_buff *skb,
				      const struct hsan_pie_woe_rx *meta);

enum hsan_woe_rx_protection {
	HSAN_WOE_RX_UNVERIFIED,
	HSAN_WOE_RX_RAW_CCMP,
	HSAN_WOE_RX_FERMION_ETH,
};

typedef void (*hsan_woe_receive_t)(void *context, struct sk_buff *skb, u16 main_peer,
				  enum hsan_woe_rx_protection protection, u32 ptk_generation);

#if IS_BUILTIN(CONFIG_HSAN_TG1_WIFI) && IS_BUILTIN(CONFIG_NF_FLOW_TABLE)
int hsan_woe_setup_tc(struct net_device *netdev, enum tc_setup_type type, void *data);
int hsan_woe_ft_quiesce(struct net_device *netdev);
void hsan_woe_ft_resume(struct net_device *netdev);
#else
static inline int hsan_woe_setup_tc(struct net_device *netdev, enum tc_setup_type type, void *data)
{
	return -EOPNOTSUPP;
}
static inline int hsan_woe_ft_quiesce(struct net_device *netdev)
{
	return 0;
}
static inline void hsan_woe_ft_resume(struct net_device *netdev)
{
}
#endif

#if IS_REACHABLE(CONFIG_HSAN_HBMB_PIE)
int hsan_pie_woe_prepare(int (*watchdog_ready)(void *), void *context);
int hsan_pie_woe_dump_cpu_queues(int (*watchdog_ready)(void *), void *context);
int hsan_pie_woe_xmit(struct sk_buff *skb, const struct hsan_woe_tx_peer *peer, u8 tid);
int hsan_pie_woe_station_add(const u8 *mac, u8 vap, u8 links, u16 user,
			     int (*watchdog_ready)(void *), void *context);
int hsan_pie_woe_station_remove(const u8 *mac, u8 vap, u8 links, u16 user,
				int (*watchdog_ready)(void *), void *context);
int hsan_pie_woe_rx_drained(int (*watchdog_ready)(void *), void *context);
int hsan_pie_woe_fence(bool tx, int (*watchdog_ready)(void *), void *context);
int hsan_pie_woe_band0_trap(const u8 *bssid, int (*watchdog_ready)(void *), void *context);
int hsan_pie_woe_bind_rx(hsan_pie_woe_receive_t receive, void *context);
void hsan_pie_woe_unbind_rx(void *context);
#else
static inline int hsan_pie_woe_prepare(int (*watchdog_ready)(void *), void *context)
{
	return -ENODEV;
}
static inline int hsan_pie_woe_dump_cpu_queues(int (*watchdog_ready)(void *), void *context)
{
	return -ENODEV;
}
static inline int hsan_pie_woe_xmit(struct sk_buff *skb,
				    const struct hsan_woe_tx_peer *peer, u8 tid)
{
	return -ENODEV;
}
static inline int hsan_pie_woe_station_add(const u8 *mac, u8 vap, u8 links, u16 user,
					   int (*watchdog_ready)(void *), void *context)
{
	return -ENODEV;
}
static inline int hsan_pie_woe_station_remove(const u8 *mac, u8 vap, u8 links, u16 user,
					      int (*watchdog_ready)(void *), void *context)
{
	return -ENODEV;
}
static inline int hsan_pie_woe_rx_drained(int (*watchdog_ready)(void *), void *context)
{
	return -ENODEV;
}
static inline int hsan_pie_woe_fence(bool tx, int (*watchdog_ready)(void *), void *context)
{
	return -ENODEV;
}
static inline int hsan_pie_woe_band0_trap(const u8 *bssid, int (*watchdog_ready)(void *), void *context)
{
	return -ENODEV;
}
static inline int hsan_pie_woe_bind_rx(hsan_pie_woe_receive_t receive, void *context)
{
	return -ENODEV;
}
static inline void hsan_pie_woe_unbind_rx(void *context)
{
}
#endif

int hsan_woe_prepare(struct device *wlan, void __iomem *wlan_regs, u32 *wid800);
int hsan_woe_verify(struct device *wlan);
int hsan_woe_dump_cpu_queues(struct device *wlan);
int hsan_woe_probe_empty(struct device *wlan);
int hsan_woe_observe_retirement(struct device *wlan);
int hsan_woe_pending_band1_tx(struct device *wlan, u16 *peer, u8 *tid);
void hsan_woe_sched_feedback_irq(struct device *wlan);
int hsan_woe_ap_attach(struct device *wlan, struct net_device *netdev, hsan_woe_receive_t receive,
		       int (*notify)(void *context, u16 main_peer, u8 tid),
		       void (*tx_ba_request)(void *context, u16 main_peer, u32 ptk_generation, u8 tid),
		       void __iomem *band1_request, void *context);
void hsan_woe_ap_detach(struct device *wlan);
int hsan_woe_band0_attach(struct device *wlan, struct net_device *netdev, hsan_woe_receive_t receive,
			  int (*notify)(void *context, u16 main_peer, u8 tid),
			  void (*tx_ba_request)(void *context, u16 main_peer, u32 ptk_generation, u8 tid),
			  void __iomem *band0_request, void *context);
void hsan_woe_band0_detach(struct device *wlan);
int hsan_woe_sta_prepare(struct device *wlan, const u8 *mac, u16 main_peer, u16 link_peer, u8 band);
int hsan_woe_sta_enable(struct device *wlan, u16 main_peer, u32 ptk_generation);
int hsan_woe_sta_block(struct device *wlan, u16 main_peer);
int hsan_woe_sta_rekey_ready(struct device *wlan, u16 main_peer);
int hsan_woe_sta_rekey(struct device *wlan, u16 main_peer, u32 ptk_generation);
int hsan_woe_sta_remove(struct device *wlan, u16 main_peer);
int hsan_woe_sta_fw_deleted(struct device *wlan, u16 main_peer, const u8 *mac);
/* The Wi-Fi state lock covers AP and station lifetime during these operations. */
int hsan_woe_static_add(struct device *wlan, u64 cookie, u16 sta_port,
			const u8 *ap, const u8 *lan_host, const u8 *lan_router);
int hsan_woe_static_remove(struct device *wlan, u64 cookie);
int hsan_woe_canary_arm(struct device *wlan, u64 cookie);
int hsan_woe_canary_remove(struct device *wlan, u64 cookie);
int hsan_woe_rx_ba(struct device *wlan, u16 main_peer, u8 tid, u16 ssn, u16 window);
int hsan_woe_xmit(struct device *wlan, struct sk_buff *skb,
		   u16 main_peer, u32 ptk_generation, u8 tid);
int hsan_woe_wcpu_query_empty(struct device *wlan, const u8 *mac, u8 *matched_cookie);
int hsan_woe_wcpu_query_empty_vap(struct device *wlan, const u8 *mac, u8 *matched_cookie, u8 vap);
int hsan_woe_decode_raw_rx(struct sk_buff *skb, u16 main_peer, bool *ccmp_verified);

#endif
