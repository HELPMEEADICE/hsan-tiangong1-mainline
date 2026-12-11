/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HSAN_WOE_STATION_H
#define HSAN_WOE_STATION_H

#include <linux/if_ether.h>
#include <linux/types.h>

#include "hsan-woe-flush.h"

struct hsan_woe_cop_mailbox;
struct hsan_woe_region;

#define HSAN_WOE_BAND0_USER	2
#define HSAN_WOE_BAND0_VPORT	1
#define HSAN_WOE_BAND0_AP_VAP	3

struct hsan_woe_station {
	u8 mac[ETH_ALEN];
	u16 main_peer;
	u16 link_peer;
	u32 ptk_generation;
	u32 msdu_addr[HSAN_WOE_TIDS];
	bool valid;
	bool tx_enabled;
	bool band0;
};

/* One unicast user and independent TX/reorder storage per AP. */
int hsan_woe_station_publish(struct hsan_woe_cop_mailbox *cop,
			     const struct hsan_woe_region *ddr,
			     struct hsan_woe_station *station);
int hsan_woe_station_authorize(struct hsan_woe_cop_mailbox *cop, u16 main_peer,
				 u16 hw_user, bool authorized);

#endif
