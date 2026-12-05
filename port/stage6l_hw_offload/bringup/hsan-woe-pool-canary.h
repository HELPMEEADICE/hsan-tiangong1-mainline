/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HSAN_WOE_POOL_CANARY_H
#define HSAN_WOE_POOL_CANARY_H

#include "hsan-woe-ba-ring.h"

struct hsan_woe_pool;

/*
 * Use the same completion and retirement evidence as the coherent-ring test.
 * The Band 1 ring is XOE 1026 in the permanently mapped WOE DDR reservation.
 * Hold the pool owner lock and keep every producer of this ring frozen until
 * the function returns. Quarantine persists across station/flow teardown.
 */
int hsan_woe_pool_canary(struct hsan_woe_pool *pool,
			 const struct hsan_woe_ba_completion *completion,
			 int (*check_retired)(void *context,
					      const struct hsan_woe_ba_completion *completion,
					      struct hsan_woe_ba_hw_sample *sample),
			 void *context, unsigned int wait_ms,
			 struct hsan_woe_ba_canary_trace *trace);
#endif
