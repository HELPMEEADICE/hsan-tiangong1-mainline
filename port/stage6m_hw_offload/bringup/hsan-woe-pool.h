/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HSAN_WOE_POOL_H
#define HSAN_WOE_POOL_H

#include <linux/compiler_types.h>
#include <linux/types.h>

struct hsan_fermion_symbol_map;
struct mutex;

struct hsan_woe_region {
	void __iomem *base;
	u32 physical;
	u32 length;
};

struct hsan_woe_table {
	void __iomem *base;
	u32 physical;
	u32 command;
	u16 depth;
	u8 stride;
	u16 id;
};

#define HSAN_WOE_TABLE_COUNT 42

struct hsan_woe_pool {
	struct mutex *owner_lock;
	struct hsan_woe_table table[HSAN_WOE_TABLE_COUNT];
	u32 ddr_used;
	u32 wid800_physical;
	bool prepared;
	bool quarantined;
};

/*
 * Hold owner_lock across preparation and every publication. Supply single,
 * exclusively owned I/O mappings for COP SRAM and the no-map DDR reservation.
 * Preserve them through flow and station teardown and for the device lifetime.
 *
 * cold_ready verifies the watchdog and all possible producers, including A9,
 * Quark, FAM and WLAN. After an I/O fault keep the pool mapped until reboot.
 */
int hsan_woe_pool_prepare(struct hsan_woe_pool *pool,
			  const struct hsan_woe_region *cop,
			  const struct hsan_woe_region *ddr,
			  int (*cold_ready)(void *context), void *context,
			  struct hsan_fermion_symbol_map *symbols);
const struct hsan_woe_table *hsan_woe_pool_table(const struct hsan_woe_pool *pool, u16 id);

#endif
