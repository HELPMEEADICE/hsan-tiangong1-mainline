/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HSAN_WOE_COP_MAILBOX_H
#define HSAN_WOE_COP_MAILBOX_H

#include <linux/compiler_types.h>
#include <linux/types.h>

struct hsan_woe_pool;
struct mutex;

#define HSAN_WOE_N2H_BYTES	16

struct hsan_woe_cop_mailbox {
	void __iomem *regs;
	struct hsan_woe_pool *pool;
	struct mutex *request_lock;
	void *watchdog_context;
	int (*watchdog_ready)(void *context);
	bool quarantined;
};

/*
 * Stage 6k hsan_woe_mailbox payload callback. Hold the WOE pool owner lock
 * and enable after COP publication. All host COP request-window users
 * share request_lock. Keep a faulted window quarantined until device reset.
 */
int hsan_woe_cop_write_payload(void *context, u16 first_word, const u32 words[8]);
int hsan_woe_cop_write_table(struct hsan_woe_cop_mailbox *cop, u16 id,
			     unsigned int byte_offset, const u32 *words, unsigned int count);
int hsan_woe_cop_pop_n2h(struct hsan_woe_cop_mailbox *cop, u8 message[HSAN_WOE_N2H_BYTES]);
#endif
