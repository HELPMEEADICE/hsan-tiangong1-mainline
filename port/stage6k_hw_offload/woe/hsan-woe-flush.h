/* SPDX-License-Identifier: GPL-2.0 */
#ifndef HSAN_WOE_FLUSH_H
#define HSAN_WOE_FLUSH_H

#include <linux/compiler_types.h>
#include <linux/mutex.h>
#include <linux/types.h>

#define HSAN_WOE_TIDS 8
#define HSAN_WOE_FLUSH_COMMANDS 2

struct hsan_woe_mailbox {
	struct mutex lock;
	void __iomem *scratch1;
	void *context;
	int (*watchdog_ready)(void *context);
	int (*write_payload)(void *context, u16 first_word,
			     const u32 words[HSAN_WOE_TIDS]);
	bool quarantined;
};

struct hsan_woe_flush_trace {
	u64 publish_ns;
	u64 consumed_ns;
	u32 notification;
	u32 observed_notification;
	u32 final_scratch;
};

/*
 * The caller serializes station/key changes, freezes new submissions, and
 * verifies PFE flow invalidation before calling. One mailbox instance must
 * be shared by every producer of the scratch1 notification.
 * Initialize its mutex before use and retain a quarantined instance until
 * the Fermion engine is reset and its queue ownership is established again.
 *
 * write_payload writes eight 32-bit values in ascending COP word-index order
 * to XOE table 1536 and waits for the COP completion. ring_word1[] comes from
 * the same live user's MSDU descriptor words, indexed by TID.
 *
 * Trace times are monotonic nanoseconds. A nonzero consumed_ns records only
 * firmware consumption. The caller retains all DMA memory and verifies the
 * old PTK's WCPU, MAC, and Quark completion state separately.
 */
int hsan_woe_flush_user(struct hsan_woe_mailbox *mailbox, u8 chip, u16 user,
			const u32 ring_word1[HSAN_WOE_TIDS],
			struct hsan_woe_flush_trace trace[HSAN_WOE_FLUSH_COMMANDS]);

#endif
