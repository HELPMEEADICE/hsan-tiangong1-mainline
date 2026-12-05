/* SPDX-License-Identifier: GPL-2.0-only */
#include <linux/bits.h>
#include <linux/errno.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/kernel.h>
#include <linux/mutex.h>
#include <linux/unaligned.h>

#include "hsan-woe-cop-mailbox.h"
#include "hsan-woe-pool.h"

#define COP_TRIGGER		0x1010
#define COP_REQUEST		0x1014
#define COP_REQUEST_DATA	0x1118
#define COP_STATUS		0x1140
#define COP_RESPONSE_DATA	0x1200
#define COP_REQ_WORDS		10
#define COP_BUSY		BIT(0)
#define COP_STATUS_ERROR	GENMASK(7, 4)
#define COP_STATUS_QUEUE_EMPTY	BIT(4)
#define COP_XOE_WRITE		0x00000211
#define COP_XOE_POP		0x00001311
#define COP_XOE_N2H_PROFILE	(8U << 24)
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

int hsan_woe_cop_write_table(struct hsan_woe_cop_mailbox *cop, u16 id,
			     unsigned int byte_offset, const u32 *words, unsigned int count)
{
	const struct hsan_woe_table *table;
	unsigned int length, i;
	int err;

	if (!cop || !cop->regs || !cop->pool || !cop->pool->owner_lock ||
	    !cop->request_lock || !cop->watchdog_ready || !words ||
	    !count || byte_offset % sizeof(u32))
		return -EINVAL;
	table = hsan_woe_pool_table(cop->pool, id);
	if (!table)
		return -ENODEV;
	length = table->depth * table->stride;
	if (byte_offset >= length || count > (length - byte_offset) / sizeof(u32))
		return -ERANGE;

	mutex_lock(cop->request_lock);
	if (cop->quarantined) {
		err = -EIO;
		goto out;
	}
	err = cop->watchdog_ready(cop->watchdog_context);
	if (err)
		goto out;
	for (i = 0; i < count; i++) {
		err = hsan_woe_cop_write_word(cop->regs,
				table->command + byte_offset + i * sizeof(u32), words[i]);
		if (err) {
			cop->quarantined = true;
			break;
		}
	}
out:
	mutex_unlock(cop->request_lock);
	return err;
}

int hsan_woe_cop_write_payload(void *context, u16 first_word, const u32 words[8])
{
	if (first_word != COP_MAILBOX_SLOT)
		return -EINVAL;
	return hsan_woe_cop_write_table(context, COP_MAILBOX_TABLE,
					first_word * sizeof(u32), words, 8);
}

int hsan_woe_cop_pop_n2h(struct hsan_woe_cop_mailbox *cop, u8 message[HSAN_WOE_N2H_BYTES])
{
	const u32 request[COP_REQ_WORDS] = { COP_XOE_N2H_PROFILE };
	unsigned int i;
	u32 status;
	int ret;

	lockdep_assert_held(cop->pool->owner_lock);
	mutex_lock(cop->request_lock);
	if (cop->quarantined) {
		ret = -EIO;
		goto unlock;
	}
	ret = cop->watchdog_ready(cop->watchdog_context);
	if (ret)
		goto unlock;
	if (readl(cop->regs + COP_TRIGGER) & COP_BUSY) {
		ret = -EBUSY;
		goto fault;
	}
	for (i = 0; i < ARRAY_SIZE(request); i++)
		writel(request[i], cop->regs + COP_REQUEST_DATA + i * sizeof(u32));
	writel(COP_XOE_POP, cop->regs + COP_REQUEST);
	writel(COP_BUSY, cop->regs + COP_TRIGGER);
	ret = readl_poll_timeout(cop->regs + COP_TRIGGER, status, !(status & COP_BUSY), 1, 1000);
	if (ret)
		goto fault;
	status = readl(cop->regs + COP_STATUS) & COP_STATUS_ERROR;
	if (status == COP_STATUS_QUEUE_EMPTY) {
		ret = -ENODATA;
		goto unlock;
	}
	if (status) {
		ret = -EIO;
		goto fault;
	}
	for (i = 0; i < HSAN_WOE_N2H_BYTES / sizeof(u32); i++)
		put_unaligned_le32(readl(cop->regs + COP_RESPONSE_DATA + i * sizeof(u32)),
				   message + HSAN_WOE_N2H_BYTES - (i + 1) * sizeof(u32));
	goto unlock;

fault:
	cop->quarantined = true;
unlock:
	mutex_unlock(cop->request_lock);
	return ret;
}
