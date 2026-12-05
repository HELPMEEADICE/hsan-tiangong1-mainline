// SPDX-License-Identifier: GPL-2.0
#include <linux/bitops.h>
#include <linux/device.h>
#include <linux/dma-mapping.h>
#include <linux/errno.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/kernel.h>
#include <linux/limits.h>
#include <linux/sizes.h>
#include <linux/string.h>

#include "hsan-woe-fam.h"

#define FAM_CELL_BYTES		512U
#define FAM_CELLS		8192U
#define FAM_BLOCK_BYTES		2048U
#define FAM_MAX_BLOCKS		0x20000U
#define FAM_TABLE_BYTES		0xa0000U

#define DP_INGRESS_CONFIG	0x01c
#define DP_BUFFER_BASE		0x028
#define DP_BUFFER_UPDATE	0x044
#define DP_BUFFER_BLOCK_SIZE	0x200
#define EQM_BUFFER_TOTAL	0x0a4
#define EQM_BUFFER_POOLS	0x388
#define FAM_STATUS		0x000
#define FAM_INIT_TAIL0		0x098
#define FAM_INIT_TAIL1		0x0a4
#define FAM_CELL_DEPTH		0x504
#define FAM_BLOCK_DEPTH		0x50c
#define FAM_RESET_BLOCK_DEPTH	0x00010000
#define FAM_INIT		0x510
#define FAM_BLOCK_TABLE		0x514
#define FAM_BLOCK_PTR0		0x530
#define FAM_BLOCK_PTR1		0x534

int hsan_woe_fam_prepare(struct hsan_woe_fam *pool, struct device *dev,
			const struct resource *buffers)
{
	const u32 cell_span = FAM_CELLS * FAM_CELL_BYTES;
	resource_size_t count;
	u32 i;

	if (!pool || !dev || !buffers || pool->blocks ||
	    resource_type(buffers) != IORESOURCE_MEM ||
	    buffers->start < BIT_ULL(31) || buffers->end < buffers->start ||
	    buffers->end > U32_MAX || !IS_ALIGNED(buffers->start, SZ_4M) ||
	    resource_size(buffers) < SZ_16M)
		return -EINVAL;

	count = (resource_size(buffers) - cell_span) / FAM_BLOCK_BYTES;
	count = round_down(min_t(resource_size_t, count, FAM_MAX_BLOCKS), 32);
	pool->blocks = dma_alloc_coherent(dev, FAM_TABLE_BYTES, &pool->blocks_dma,
					  GFP_KERNEL);
	if (!pool->blocks)
		return -ENOMEM;
	if (pool->blocks_dma > U32_MAX - (FAM_TABLE_BYTES - 1) ||
	    !IS_ALIGNED(pool->blocks_dma, sizeof(*pool->blocks))) {
		dma_free_coherent(dev, FAM_TABLE_BYTES, pool->blocks, pool->blocks_dma);
		memset(pool, 0, sizeof(*pool));
		return -ERANGE;
	}

	pool->dev = get_device(dev);
	pool->cell_base = buffers->start;
	pool->block_base = buffers->start + cell_span;
	pool->block_count = count;
	for (i = 0; i < pool->block_count; i++)
		pool->blocks[i] = cpu_to_le32(pool->block_base + i * FAM_BLOCK_BYTES);
	return 0;
}

int hsan_woe_fam_publish(struct hsan_woe_fam *pool, void __iomem *dp,
			void __iomem *eqm, void __iomem *fam,
			int (*watchdog_ready)(void *context), void *context)
{
	u32 depth, value;
	int ret;

	if (!pool || !pool->blocks || !dp || !eqm || !fam || !watchdog_ready)
		return -EINVAL;
	if (pool->published)
		return -EBUSY;

	ret = watchdog_ready(context);
	if (ret)
		return ret;

	/* HBMB 600 retains the documented reset depth with no table installed. */
	depth = readl(fam + FAM_BLOCK_DEPTH);
	if ((readl(fam + FAM_STATUS) & BIT(0)) || readl(fam + FAM_BLOCK_TABLE) ||
	    (depth && depth != FAM_RESET_BLOCK_DEPTH))
		return -EBUSY;

	dma_wmb();
	writel(pool->cell_base & GENMASK(30, 0), dp + DP_BUFFER_BASE);
	value = readl(dp + DP_INGRESS_CONFIG);
	writel(value | BIT(16), dp + DP_INGRESS_CONFIG);
	writel(FAM_CELLS, fam + FAM_CELL_DEPTH);
	value = readl(eqm + EQM_BUFFER_POOLS);
	writel((value & GENMASK(31, 16)) | FAM_CELLS, eqm + EQM_BUFFER_POOLS);
	writel(min(8128U, FAM_CELLS + pool->block_count - 64), eqm + EQM_BUFFER_TOTAL);
	/* 2048-byte blocks select encoding zero on HBMB 600. */
	writel(0, dp + DP_BUFFER_BLOCK_SIZE);
	pool->published = true;
	writel(lower_32_bits(pool->blocks_dma), fam + FAM_BLOCK_TABLE);
	writel(pool->block_count, fam + FAM_BLOCK_DEPTH);
	value = FAM_CELLS | (min(0x4000U, pool->block_count) << 16);
	writel(value, eqm + EQM_BUFFER_POOLS);
	writel(0, fam + FAM_BLOCK_PTR0);
	writel(0, fam + FAM_BLOCK_PTR1);
	writel(1, fam + FAM_INIT);
	ret = readl_poll_timeout(fam + FAM_STATUS, value, value & BIT(0), 10, 20000);
	if (ret)
		return ret;
	writel(1, dp + DP_BUFFER_UPDATE);
	writel(0, dp + DP_BUFFER_UPDATE);
	/* The stock FAM initialization ends with these writes in this order. */
	writel(1, fam + FAM_INIT_TAIL0);
	writel(1, fam + FAM_INIT_TAIL1);
	if (readl(fam + FAM_INIT_TAIL0) != 1 || readl(fam + FAM_INIT_TAIL1) != 1)
		return -EIO;
	pool->ready = true;
	return 0;
}

int hsan_woe_fam_release(struct hsan_woe_fam *pool, bool reset_asserted)
{
	if (!pool || !pool->blocks)
		return -EINVAL;
	if (pool->published && !reset_asserted)
		return -EBUSY;

	dma_free_coherent(pool->dev, FAM_TABLE_BYTES, pool->blocks, pool->blocks_dma);
	put_device(pool->dev);
	memset(pool, 0, sizeof(*pool));
	return 0;
}
