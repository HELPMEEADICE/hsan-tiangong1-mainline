/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HSAN_WOE_BA_RING_H
#define HSAN_WOE_BA_RING_H

#include <linux/types.h>

#define HSAN_WOE_BA_SLOTS 256
#define HSAN_WOE_BA_WORDS 4

struct device;

struct hsan_woe_ba_ring {
	struct device *dev;
	__le32 *entries;
	dma_addr_t dma;
	bool quarantined;
};

struct hsan_woe_ba_hw_sample {
	u64 mac_base;
	u64 quark_base;
	u16 depth;
	u16 producer;
	u16 consumer;
};

struct hsan_woe_ba_completion {
	struct hsan_woe_ba_hw_sample before;
	struct hsan_woe_ba_hw_sample after;
	u64 ptk_generation;
	u16 link_peer;
	u8 tid;
	__le32 old_row[HSAN_WOE_BA_WORDS];
	__le32 dma_row[HSAN_WOE_BA_WORDS];
};

struct hsan_woe_ba_canary_trace {
	u64 written_ns;
	u64 checked_ns;
	u16 slot;
	__le32 original[HSAN_WOE_BA_WORDS];
	__le32 canary[HSAN_WOE_BA_WORDS];
	__le32 immediate[HSAN_WOE_BA_WORDS];
	__le32 delayed[HSAN_WOE_BA_WORDS];
};

/*
 * Start with a zeroed ring. The owner serializes binding, observation,
 * retirement, canary sampling and teardown, including the canary delay.
 * window_base and window_size describe a bus-address range independently
 * verified accessible through both the MAC and the Quark DDR configuration.
 */
int hsan_woe_ba_ring_alloc(struct hsan_woe_ba_ring *ring, struct device *dev,
			  u32 window_base, u32 window_size);

/*
 * The completion is from one isolated Band 1 BA write for the indicated
 * peer/TID and PTK generation. Record its row around the producer advance,
 * while excluding all other producers and software writers.
 *
 * check_retired must verify the same generation and target with new PFE
 * matches, A9 submissions, and all other writers to the shared BA ring
 * frozen. It verifies flow invalidation, both Quark acknowledgments, a fresh
 * WCPU empty reply, stable MAC/MQOE/MSDU/release completion state, and
 * watchdog readiness. It retains the old generation and returns the actual
 * DMA binding and full phase-bearing MAC cursors on each call. On failure
 * the owner keeps admission frozen. Neither flow retirement nor this
 * test frees the ring.
 */
int hsan_woe_ba_ring_canary(struct hsan_woe_ba_ring *ring,
			   const struct hsan_woe_ba_completion *completion,
			   int (*check_retired)(void *context,
						const struct hsan_woe_ba_completion *completion,
						struct hsan_woe_ba_hw_sample *sample),
			   void *context, unsigned int wait_ms,
			   struct hsan_woe_ba_canary_trace *trace);

/* Device teardown only. Both consumers must have lost DMA access. */
int hsan_woe_ba_ring_free(struct hsan_woe_ba_ring *ring, bool device_dma_stopped);

#endif
