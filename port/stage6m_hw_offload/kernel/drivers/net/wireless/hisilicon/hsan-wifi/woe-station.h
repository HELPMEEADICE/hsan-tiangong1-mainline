/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HSAN_WOE_STATION_H
#define HSAN_WOE_STATION_H

#include <linux/if_ether.h>
#include <linux/types.h>

#include "hsan-woe-flush.h"

struct hsan_woe_cop_mailbox;
struct hsan_woe_region;

struct hsan_woe_station {
	u8 mac[ETH_ALEN];
	u16 main_peer;
	u16 link_peer;
	u32 ptk_generation;
	u32 msdu_addr[HSAN_WOE_TIDS];
	bool valid;
	bool tx_enabled;
};

/* Single unicast station, hardware user 0, on the HBMB Band 1 test AP. */
int hsan_woe_station_publish(struct hsan_woe_cop_mailbox *cop,
			     const struct hsan_woe_region *ddr,
			     struct hsan_woe_station *station);
int hsan_woe_station_authorize(struct hsan_woe_cop_mailbox *cop, u16 main_peer, bool authorized);

#endif
