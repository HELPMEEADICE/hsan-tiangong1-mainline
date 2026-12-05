/* SPDX-License-Identifier: GPL-2.0-only */
#include <linux/bitops.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/io.h>
#include <linux/string.h>
#include <linux/timekeeping.h>

#include "hsan-woe-pool.h"
#include "hsan-woe-pool-canary.h"

#define BA_SLOT_MASK	(HSAN_WOE_BA_SLOTS - 1)
#define BA_PHASE	BIT(15)
#define BA_ROW_BYTES	(HSAN_WOE_BA_WORDS * sizeof(__le32))

static bool hsan_woe_ba_bound(const struct hsan_woe_table *table,
			      const struct hsan_woe_ba_hw_sample *sample)
{
	return sample->mac_base == table->physical && sample->quark_base == table->command &&
	       sample->depth == table->depth &&
	       !((sample->producer | sample->consumer) & ~(BA_SLOT_MASK | BA_PHASE));
}

static u16 hsan_woe_ba_next(u16 cursor)
{
	if ((cursor & BA_SLOT_MASK) == BA_SLOT_MASK)
		return (cursor ^ BA_PHASE) & BA_PHASE;
	return cursor + 1;
}

static bool hsan_woe_ba_retired(const struct hsan_woe_table *table,
				const struct hsan_woe_ba_completion *completion,
				const struct hsan_woe_ba_hw_sample *sample)
{
	return hsan_woe_ba_bound(table, sample) &&
	       sample->producer == completion->after.producer &&
	       sample->consumer == sample->producer;
}

/* Use only aligned 32-bit I/O accesses to the shared DMA window. */
static void hsan_woe_read_ba(void __iomem *row, __le32 words[HSAN_WOE_BA_WORDS])
{
	unsigned int i;

	for (i = 0; i < HSAN_WOE_BA_WORDS; i++)
		words[i] = cpu_to_le32(readl(row + i * sizeof(u32)));
}

static void hsan_woe_write_ba(void __iomem *row, const __le32 words[HSAN_WOE_BA_WORDS])
{
	unsigned int i;

	for (i = 0; i < HSAN_WOE_BA_WORDS; i++)
		writel(le32_to_cpu(words[i]), row + i * sizeof(u32));
}

int hsan_woe_pool_canary(struct hsan_woe_pool *pool,
			 const struct hsan_woe_ba_completion *completion,
			 int (*check_retired)(void *context,
					      const struct hsan_woe_ba_completion *completion,
					      struct hsan_woe_ba_hw_sample *sample),
			 void *context, unsigned int wait_ms,
			 struct hsan_woe_ba_canary_trace *trace)
{
	static const __le32 pattern[HSAN_WOE_BA_WORDS] = {
		cpu_to_le32(0x6bba231a), cpu_to_le32(0xa66ae51b),
		cpu_to_le32(0xb1d3aa97), cpu_to_le32(0x606bf19c),
	};
	struct hsan_woe_ba_hw_sample sample = {};
	const struct hsan_woe_table *table;
	__le32 restored[HSAN_WOE_BA_WORDS];
	void __iomem *row;
	int err;

	if (!pool || !pool->owner_lock || !completion || !check_retired ||
	    !wait_ms || !trace || completion->tid > 7)
		return -EINVAL;
	memset(trace, 0, sizeof(*trace));
	if (pool->quarantined)
		return -EIO;
	table = hsan_woe_pool_table(pool, 1026);
	if (!table || table->depth != HSAN_WOE_BA_SLOTS || table->stride != BA_ROW_BYTES)
		return -ENODEV;

	if (!hsan_woe_ba_bound(table, &completion->before) ||
	    !hsan_woe_ba_bound(table, &completion->after) ||
	    completion->before.consumer != completion->before.producer ||
	    completion->after.producer != hsan_woe_ba_next(completion->before.producer) ||
	    !memcmp(completion->old_row, completion->dma_row, sizeof(pattern)) ||
	    !memcmp(pattern, completion->dma_row, sizeof(pattern)))
		return -ESTALE;
	err = check_retired(context, completion, &sample);
	if (err)
		return err;
	if (!hsan_woe_ba_retired(table, completion, &sample))
		return -EBUSY;

	trace->slot = completion->before.producer & BA_SLOT_MASK;
	row = table->base + trace->slot * table->stride;
	hsan_woe_read_ba(row, trace->original);
	if (memcmp(trace->original, completion->dma_row, sizeof(pattern)))
		return -ESTALE;
	memcpy(trace->canary, pattern, sizeof(pattern));
	trace->written_ns = ktime_get_ns();
	hsan_woe_write_ba(row, pattern);
	hsan_woe_read_ba(row, trace->immediate);
	if (memcmp(trace->immediate, pattern, sizeof(pattern)))
		goto quarantine;
	msleep(wait_ms);

	memset(&sample, 0, sizeof(sample));
	err = check_retired(context, completion, &sample);
	hsan_woe_read_ba(row, trace->delayed);
	trace->checked_ns = ktime_get_ns();
	if (err || !hsan_woe_ba_retired(table, completion, &sample) ||
	    memcmp(trace->delayed, pattern, sizeof(pattern)))
		goto quarantine;

	hsan_woe_write_ba(row, trace->original);
	hsan_woe_read_ba(row, restored);
	if (memcmp(restored, trace->original, sizeof(restored)))
		goto quarantine;
	return 0;

quarantine:
	pool->quarantined = true;
	return -EIO;
}
