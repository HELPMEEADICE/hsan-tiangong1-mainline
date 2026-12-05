/* SPDX-License-Identifier: GPL-2.0-only */
#include <linux/bits.h>
#include <linux/errno.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/mutex.h>

#include "hsan-woe-cop-mailbox.h"
#include "hsan-woe-pool.h"

#define COP_TRIGGER		0x1010
#define COP_REQUEST		0x1014
#define COP_REQUEST_DATA	0x1118
#define COP_STATUS		0x1140
#define COP_REQ_WORDS		10
#define COP_BUSY		BIT(0)
#define COP_STATUS_ERROR	GENMASK(7, 4)
#define COP_XOE_WRITE		0x00000211
#define COP_ELEMENT_LE32	(2U << 16)
#define COP_MAILBOX_TABLE	1536
#define COP_MAILBOX_SLOT	32

static int hsan_woe_cop_write_word(void __iomem *regs, u32 command, u32 payload)
{
	u32 request[COP_REQ_WORDS] = { command, COP_ELEMENT_LE32, payload };
	u32 status;
	unsigned int i;
	int err;

	if (readl(regs + COP_TRIGGER) & COP_BUSY)
		return -EBUSY;
	for (i = 0; i < COP_REQ_WORDS; i++)
		writel(request[i], regs + COP_REQUEST_DATA + i * sizeof(u32));
	writel(COP_XOE_WRITE, regs + COP_REQUEST);
	writel(COP_BUSY, regs + COP_TRIGGER);
	err = readl_poll_timeout(regs + COP_TRIGGER, status, !(status & COP_BUSY), 1, 1000);
	if (err)
		return err;
	return readl(regs + COP_STATUS) & COP_STATUS_ERROR ? -EIO : 0;
}

int hsan_woe_cop_write_payload(void *context, u16 first_word, const u32 words[8])
{
	struct hsan_woe_cop_mailbox *cop = context;
	const struct hsan_woe_table *table;
	unsigned int i;
	int err;

	if (!cop || !cop->regs || !cop->pool || !cop->pool->owner_lock ||
	    !cop->request_lock || !cop->watchdog_ready || !words ||
	    first_word != COP_MAILBOX_SLOT)
		return -EINVAL;
	table = hsan_woe_pool_table(cop->pool, COP_MAILBOX_TABLE);
	if (!table || table->stride != sizeof(u32) || table->depth < first_word + 8)
		return -ENODEV;

	mutex_lock(cop->request_lock);
	if (cop->quarantined) {
		err = -EIO;
		goto out;
	}
	err = cop->watchdog_ready(cop->watchdog_context);
	if (err)
		goto out;
	for (i = 0; i < 8; i++) {
		err = hsan_woe_cop_write_word(cop->regs,
				table->command + (first_word + i) * sizeof(u32), words[i]);
		if (err) {
			cop->quarantined = true;
			break;
		}
	}
out:
	mutex_unlock(cop->request_lock);
	return err;
}
