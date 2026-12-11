/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HSAN_WOE_RING_H
#define HSAN_WOE_RING_H

#include "hsan-woe-pool.h"

struct hsan_woe_rings {
	struct hsan_woe_pool *pool;
	void __iomem *cop_regs;
	void __iomem *mqoe_regs;
	void __iomem *eps_map;
	void __iomem *wlan_regs;
	void __iomem *pub;
	int (*watchdog_ready)(void *context);
	void *watchdog_context;
	u32 ddr_physical;
	u32 ddr_length;
	bool reset;
	bool published;
};

struct hsan_woe_free_sample {
	u32 producer[2];
	u32 consumer[2];
	u32 first_word[2][2];
};

/* 256 selects the next producer slot in the selected BA ring. */
#define HSAN_WOE_BA_NEXT_SLOT	256

struct hsan_woe_retire_tid {
	u32 release[4];
	u32 msdu_tx;
	u32 msdu_link1;
};

struct hsan_woe_retire_sample {
	u64 sampled_ns;
	u64 ba_mac;
	u64 ba_mqoe;
	u32 msdu_mac;
	u32 mqoe_ba[4];
	u32 mqoe_rx[3];
	u32 rpu_rx[2];
	u32 ppdu[2];
	u32 ba_producer;
	u32 ba_consumer;
	u16 ba_depth;
	u16 ba_slot;
	__le32 ba_row[4];
	struct hsan_woe_retire_tid tid[8];
};

/*
 * All operations require pool->owner_lock. The caller owns every window and
 * holds producer admission closed across reset, publication and launch.
 * COP reset clears SRAM and must precede hsan_woe_pool_prepare().
 */
int hsan_woe_ring_reset(struct hsan_woe_rings *rings,
			const struct hsan_woe_region *ddr);
int hsan_woe_ring_publish(struct hsan_woe_rings *rings);
int hsan_woe_ring_verify(struct hsan_woe_rings *rings);
int hsan_woe_ring_sample_band1(struct hsan_woe_rings *rings,
			      struct hsan_woe_free_sample *sample);
int hsan_woe_ring_sample_peer(struct hsan_woe_rings *rings, u16 main_peer,
			      u16 woe_user, u16 ba_slot, u8 band,
			      struct hsan_woe_retire_sample *sample);
int hsan_woe_ring_sample_retirement(struct hsan_woe_rings *rings, u16 main_peer,
				   u16 woe_user, u16 ba_slot,
				   struct hsan_woe_retire_sample *sample);

#endif
