// SPDX-License-Identifier: GPL-2.0
#include <linux/bitfield.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/string.h>
#include <linux/timekeeping.h>

#include "hsan-woe-flush.h"

#define HSAN_WOE_NOTIFY_VALID	BIT(31)
#define HSAN_WOE_NOTIFY_CMD	GENMASK(27, 24)
#define HSAN_WOE_NOTIFY_USER	GENMASK(16, 8)
#define HSAN_WOE_NOTIFY_SLOT	GENMASK(7, 2)
#define HSAN_WOE_NOTIFY_CHIP	GENMASK(1, 0)
#define HSAN_WOE_PAYLOAD_WORD	32
#define HSAN_WOE_WAIT_US	100000

static int
hsan_woe_flush_command(struct hsan_woe_mailbox *mailbox, u8 command, u8 chip,
		       u16 user, const u32 words[HSAN_WOE_TIDS],
		       struct hsan_woe_flush_trace *trace)
{
	int err;

	err = readl_poll_timeout(mailbox->scratch1, trace->final_scratch,
				!trace->final_scratch, 100, HSAN_WOE_WAIT_US);
	if (err)
		return err;

	err = mailbox->watchdog_ready(mailbox->context);
	if (err)
		return err;

	err = mailbox->write_payload(mailbox->context, HSAN_WOE_PAYLOAD_WORD,
				     words);
	if (err)
		return err;

	err = mailbox->watchdog_ready(mailbox->context);
	if (err)
		return err;

	trace->notification = HSAN_WOE_NOTIFY_VALID |
			      FIELD_PREP(HSAN_WOE_NOTIFY_CMD, command) |
			      FIELD_PREP(HSAN_WOE_NOTIFY_USER, user) |
			      FIELD_PREP(HSAN_WOE_NOTIFY_SLOT,
					 HSAN_WOE_PAYLOAD_WORD) |
			      FIELD_PREP(HSAN_WOE_NOTIFY_CHIP, chip);
	trace->publish_ns = ktime_get_ns();
	/* The COP completion precedes publication to the Quark mailbox. */
	writel(trace->notification, mailbox->scratch1);
	trace->observed_notification = readl(mailbox->scratch1);
	trace->final_scratch = trace->observed_notification;
	if (trace->final_scratch && trace->final_scratch != trace->notification)
		return -EIO;

	err = readl_poll_timeout(mailbox->scratch1, trace->final_scratch,
				!trace->final_scratch, 100, HSAN_WOE_WAIT_US);
	if (!err)
		trace->consumed_ns = ktime_get_ns();
	return err;
}

int hsan_woe_flush_user(struct hsan_woe_mailbox *mailbox, u8 chip, u16 user,
			const u32 ring_word1[HSAN_WOE_TIDS],
			struct hsan_woe_flush_trace trace[HSAN_WOE_FLUSH_COMMANDS])
{
	const u32 zero[HSAN_WOE_TIDS] = {};
	int err;

	memset(trace, 0, sizeof(*trace) * HSAN_WOE_FLUSH_COMMANDS);
	if (!FIELD_FIT(HSAN_WOE_NOTIFY_CHIP, chip) ||
	    !FIELD_FIT(HSAN_WOE_NOTIFY_USER, user))
		return -EINVAL;

	mutex_lock(&mailbox->lock);
	if (mailbox->quarantined) {
		err = -EIO;
		goto unlock;
	}

	err = hsan_woe_flush_command(mailbox, 2, chip, user, zero, &trace[0]);
	if (!err) {
		usleep_range(10000, 20000);
		err = hsan_woe_flush_command(mailbox, 5, chip, user, ring_word1,
					     &trace[1]);
	}

	/* Leave the payload and all live DMA mappings intact on failure. */
	if (err)
		mailbox->quarantined = true;
unlock:
	mutex_unlock(&mailbox->lock);
	return err;
}
