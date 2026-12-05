/* SPDX-License-Identifier: GPL-2.0 */
#ifndef HSAN_WOE_FAM_H
#define HSAN_WOE_FAM_H

#include <linux/ioport.h>
#include <linux/types.h>

struct device;

struct hsan_woe_fam {
	struct device *dev;
	__le32 *blocks;
	dma_addr_t blocks_dma;
	u32 cell_base;
	u32 block_base;
	u32 block_count;
	bool published;
	bool ready;
};

/* The PIE owner supplies its exclusive no-map packet-buffer reservation. */
int hsan_woe_fam_prepare(struct hsan_woe_fam *pool, struct device *dev,
			const struct resource *buffers);

/* Publish only while PIE owns all three mappings and producers are quiescent. */
int hsan_woe_fam_publish(struct hsan_woe_fam *pool, void __iomem *dp,
			void __iomem *eqm, void __iomem *fam,
			int (*watchdog_ready)(void *context), void *context);

/* Once published, the allocation survives failures until a confirmed reset. */
int hsan_woe_fam_release(struct hsan_woe_fam *pool,
			 bool reset_asserted);

#endif
