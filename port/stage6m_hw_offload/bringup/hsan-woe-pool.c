/* SPDX-License-Identifier: GPL-2.0-only */
#include <linux/errno.h>
#include <linux/io.h>
#include <linux/kernel.h>
#include <linux/lockdep.h>
#include <linux/mutex.h>
#include <linux/string.h>

#include "hsan-fermion-reloc.h"
#include "hsan-woe-pool.h"
#include "hsan-woe-pool-layout.h"

static bool hsan_woe_region_valid(const struct hsan_woe_region *region,
				  u32 used, u32 limit, bool ddr)
{
	return region && region->base && IS_ALIGNED(region->physical, 32) &&
	       region->physical >= (ddr ? 0x80000000U : 1U) &&
	       region->physical < limit && region->length >= used &&
	       region->length <= limit - region->physical;
}

static void hsan_woe_init_rx_comp(const struct hsan_woe_table *comp, u32 msdu)
{
	u16 slot;

	for (slot = 0; slot < comp->depth; slot++)
		writel_relaxed(msdu, comp->base + slot * comp->stride);
}

static bool hsan_woe_rx_comp_ready(const struct hsan_woe_table *comp, u32 msdu)
{
	u16 slot;

	for (slot = 0; slot < comp->depth; slot++)
		if (readl(comp->base + slot * comp->stride) != msdu ||
		    readl(comp->base + slot * comp->stride + sizeof(u32)))
			return false;
	return true;
}

int hsan_woe_pool_prepare(struct hsan_woe_pool *pool,
			  const struct hsan_woe_region *cop,
			  const struct hsan_woe_region *ddr,
			  int (*cold_ready)(void *context), void *context,
			  struct hsan_fermion_symbol_map *symbols)
{
	struct hsan_fermion_symbol_map map = {};
	const struct hsan_woe_table *msdu, *completion[2];
	unsigned int i;
	int err;

	if (!pool || !pool->owner_lock || !symbols || !cold_ready)
		return -EINVAL;
	lockdep_assert_held(pool->owner_lock);
	if (pool->quarantined)
		return -EIO;
	if (pool->prepared)
		return -EALREADY;
	if (!hsan_woe_region_valid(cop, HSAN_WOE_COP_USED, 0x80000000U, false) ||
	    !hsan_woe_region_valid(ddr, HSAN_WOE_DDR_USED, U32_MAX, true))
		return -ERANGE;
	for (i = 0; i < HSAN_FERMION_SYMBOL_COUNT; i++) {
		u32 value = hsan_woe_pool_symbols[i].offset;

		if (hsan_woe_pool_symbols[i].ddr)
			value += ddr->physical;
		err = hsan_fermion_set_symbol(&map, i, value);
		if (err)
			return err;
	}

	for (i = 0; i < HSAN_WOE_TABLE_COUNT; i++) {
		const struct hsan_woe_profile *profile = &hsan_woe_profiles[i];
		const struct hsan_woe_region *region = profile->ddr ? ddr : cop;
		u32 command_base = profile->ddr ? ddr->physical : 0x01000000U;

		pool->table[i] = (struct hsan_woe_table) {
			.base = region->base + profile->offset,
			.physical = region->physical + profile->offset,
			.command = command_base + profile->offset,
			.depth = profile->depth,
			.stride = profile->stride,
			.id = profile->id,
		};
	}
	msdu = &pool->table[HSAN_WOE_TABLE_MSDU];
	completion[0] = &pool->table[HSAN_WOE_TABLE_RX_COMP_0];
	completion[1] = &pool->table[HSAN_WOE_TABLE_RX_COMP_1];
	err = cold_ready(context);
	if (err)
		return err;
	memset_io(cop->base, 0, HSAN_WOE_COP_USED);
	memset_io(ddr->base, 0, HSAN_WOE_DDR_USED);
	hsan_woe_init_rx_comp(completion[0], msdu->physical);
	hsan_woe_init_rx_comp(completion[1], msdu->physical);
	wmb();
	if (!hsan_woe_rx_comp_ready(completion[0], msdu->physical) ||
	    !hsan_woe_rx_comp_ready(completion[1], msdu->physical)) {
		pool->quarantined = true;
		return -EIO;
	}
	err = cold_ready(context);
	if (err) {
		pool->quarantined = true;
		return err;
	}
	pool->wid800_physical = cop->physical + HSAN_WOE_WID800_OFFSET;
	pool->ddr_used = HSAN_WOE_DDR_USED;
	*symbols = map;
	pool->prepared = true;
	return 0;
}

const struct hsan_woe_table *hsan_woe_pool_table(const struct hsan_woe_pool *pool, u16 id)
{
	unsigned int i;

	lockdep_assert_held(pool->owner_lock);
	if (!pool->prepared || pool->quarantined)
		return NULL;
	for (i = 0; i < HSAN_WOE_TABLE_COUNT; i++)
		if (pool->table[i].id == id)
			return &pool->table[i];
	return NULL;
}
