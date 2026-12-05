// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bitops.h>
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/dma-mapping.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/timekeeping.h>

#include "hsan-woe-ba-ring.h"

#define BA_BYTES	(HSAN_WOE_BA_SLOTS * HSAN_WOE_BA_WORDS * sizeof(__le32))
#define BA_ALIGN	16
#define BA_INDEX	(HSAN_WOE_BA_SLOTS - 1)
#define BA_PHASE	BIT(15)

static bool hsan_woe_ba_bound(const struct hsan_woe_ba_ring *ring,
			     const struct hsan_woe_ba_hw_sample *sample)
{
	return sample->mac_base == ring->dma && sample->quark_base == ring->dma &&
	       sample->depth == HSAN_WOE_BA_SLOTS &&
	       !((sample->producer | sample->consumer) & ~(BA_PHASE | BA_INDEX));
}

static u16 hsan_woe_ba_next(u16 cursor)
{
	if ((cursor & BA_INDEX) == BA_INDEX)
		return (cursor ^ BA_PHASE) & BA_PHASE;
	return cursor + 1;
}

static void hsan_woe_ba_read(const __le32 *row, __le32 words[HSAN_WOE_BA_WORDS])
{
	unsigned int i;

	dma_rmb();
	for (i = 0; i < HSAN_WOE_BA_WORDS; i++)
		words[i] = READ_ONCE(row[i]);
}

static void hsan_woe_ba_write(__le32 *row, const __le32 words[HSAN_WOE_BA_WORDS])
{
	unsigned int i;

	for (i = 0; i < HSAN_WOE_BA_WORDS; i++)
		WRITE_ONCE(row[i], words[i]);
	dma_wmb();
}

int hsan_woe_ba_ring_alloc(struct hsan_woe_ba_ring *ring, struct device *dev,
			  u32 window_base, u32 window_size)
{
	const u64 window_end = (u64)window_base + window_size;
	dma_addr_t dma;
	__le32 *entries;

	if (ring->entries)
		return -EBUSY;
	if (window_size < BA_BYTES || window_end > BIT_ULL(32))
		return -ERANGE;

	entries = dma_alloc_coherent(dev, BA_BYTES, &dma, GFP_KERNEL);
	if (!entries)
		return -ENOMEM;
	if (!dma || !IS_ALIGNED(dma, BA_ALIGN) ||
	    !IS_ALIGNED((unsigned long)entries, BA_ALIGN) ||
	    dma < window_base || dma > window_end - BA_BYTES) {
		dma_free_coherent(dev, BA_BYTES, entries, dma);
		return -ERANGE;
	}
	memset(entries, 0, BA_BYTES);
	dma_wmb();
	ring->dev = get_device(dev);
	ring->entries = entries;
	ring->dma = dma;
	ring->quarantined = false;
	return 0;
}

static bool hsan_woe_ba_retired(const struct hsan_woe_ba_ring *ring,
			       const struct hsan_woe_ba_completion *completion,
			       const struct hsan_woe_ba_hw_sample *state)
{
	return hsan_woe_ba_bound(ring, state) &&
	       state->producer == completion->after.producer &&
	       state->consumer == state->producer;
}

int hsan_woe_ba_ring_canary(struct hsan_woe_ba_ring *ring,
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
	struct hsan_woe_ba_hw_sample state = {};
	__le32 *row;
	int err;

	if (!trace)
		return -EINVAL;
	memset(trace, 0, sizeof(*trace));
	if (!ring->entries || !completion || !check_retired || !wait_ms || completion->tid > 7)
		return -EINVAL;
	if (ring->quarantined)
		return -EIO;
	if (!hsan_woe_ba_bound(ring, &completion->before) ||
	    !hsan_woe_ba_bound(ring, &completion->after) ||
	    completion->before.consumer != completion->before.producer ||
	    completion->after.producer != hsan_woe_ba_next(completion->before.producer) ||
	    !memcmp(completion->old_row, completion->dma_row, sizeof(pattern)) ||
	    !memcmp(pattern, completion->dma_row, sizeof(pattern)))
		return -ESTALE;

	err = check_retired(context, completion, &state);
	if (err)
		return err;
	if (!hsan_woe_ba_retired(ring, completion, &state))
		return -EBUSY;

	trace->slot = completion->before.producer & BA_INDEX;
	row = ring->entries + trace->slot * HSAN_WOE_BA_WORDS;
	hsan_woe_ba_read(row, trace->original);
	if (memcmp(trace->original, completion->dma_row, sizeof(pattern)))
		return -ESTALE;

	memcpy(trace->canary, pattern, sizeof(pattern));
	trace->written_ns = ktime_get_ns();
	hsan_woe_ba_write(row, pattern);
	hsan_woe_ba_read(row, trace->immediate);
	if (memcmp(trace->immediate, pattern, sizeof(pattern)))
		goto quarantine;

	msleep(wait_ms);
	memset(&state, 0, sizeof(state));
	err = check_retired(context, completion, &state);
	hsan_woe_ba_read(row, trace->delayed);
	trace->checked_ns = ktime_get_ns();
	if (err || !hsan_woe_ba_retired(ring, completion, &state) ||
	    memcmp(trace->delayed, pattern, sizeof(pattern)))
		goto quarantine;
	hsan_woe_ba_write(row, trace->original);
	return 0;

quarantine:
	/* Retain the observed bytes for diagnosis instead of restoring into a live ring. */
	ring->quarantined = true;
	return -EIO;
}

int hsan_woe_ba_ring_free(struct hsan_woe_ba_ring *ring, bool device_dma_stopped)
{
	if (!ring->entries)
		return 0;
	if (!device_dma_stopped)
		return -EBUSY;
	dma_free_coherent(ring->dev, BA_BYTES, ring->entries, ring->dma);
	put_device(ring->dev);
	memset(ring, 0, sizeof(*ring));
	return 0;
}
