// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bitops.h>
#include <linux/errno.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/kernel.h>
#include <linux/limits.h>
#include <linux/string.h>

#include "hsan-fermion-prepare.h"

#define PREPARE_CLOCK_WORD	0x00000007
#define PREPARE_RESET_WORD	0x0000003f
#define QUARK_ACK_TIMEOUT_US	10000
#define QUARK_PREPARE_BIT	BIT(0)
#define QUARK_MODE_MASK		GENMASK(25, 24)
#define QUARK_MODE_VALUE	BIT(24)

static const u16 quark_preparation_controls[] = { 0x14, 0x24, 0x2c, 0x50, 0x54, 0x58 };
static const u16 quark_preparation_acks[] = { 0x18, 0x28, 0x30 };

static int hsan_fermion_prepare_sample(void __iomem *regs, u32 *words)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(quark_preparation_controls); i++) {
		words[i] = readl(regs + quark_preparation_controls[i]);
		if (words[i] == U32_MAX)
			return -EIO;
	}
	return 0;
}

static int hsan_fermion_prepare_request(void __iomem *reg)
{
	u32 value = readl(reg);

	if (value == U32_MAX)
		return -EIO;
	if (value & QUARK_PREPARE_BIT)
		return -EBUSY;
	writel(value | QUARK_PREPARE_BIT, reg);
	return 0;
}

static int hsan_fermion_prepare_wait(void __iomem *reg, u32 *ack)
{
	return readl_poll_timeout(reg, *ack, *ack != U32_MAX && (*ack & QUARK_PREPARE_BIT),
				  1, QUARK_ACK_TIMEOUT_US);
}

int hsan_fermion_prepare(struct hsan_fermion_imem *imem, bool cpu_mode_confirmed,
			  struct hsan_fermion_prepare_trace *trace)
{
	void __iomem *regs = imem->quark_regs;
	u32 mode;
	unsigned int i;
	int err;

	memset(trace, 0, sizeof(*trace));
	if (!cpu_mode_confirmed)
		return -EOPNOTSUPP;
	if (imem->quarantined)
		return -EIO;
	err = hsan_fermion_imem_snapshot(imem, &trace->initial);
	if (err)
		return err;
	if (trace->initial.clock_word != PREPARE_CLOCK_WORD ||
	    trace->initial.reset_word != PREPARE_RESET_WORD)
		return -EAGAIN;
	err = hsan_fermion_prepare_sample(regs, trace->old_control);
	if (err)
		return err;
	for (i = 0; i < ARRAY_SIZE(quark_preparation_acks); i++) {
		if (trace->initial.ready[i] == U32_MAX)
			return -EIO;
		if ((trace->initial.ready[i] | trace->old_control[i]) & QUARK_PREPARE_BIT)
			return -EBUSY;
	}

	/* Same mode field and write order as stock hi_quk_init(). */
	mode = (trace->old_control[5] & ~QUARK_MODE_MASK) | QUARK_MODE_VALUE;
	trace->wrote = true;
	writel(mode, regs + quark_preparation_controls[5]);
	writel(0, regs + quark_preparation_controls[3]);
	writel(0, regs + quark_preparation_controls[4]);
	err = hsan_fermion_prepare_request(regs + quark_preparation_controls[0]);
	if (err)
		goto quarantine;
	err = hsan_fermion_prepare_wait(regs + quark_preparation_acks[0],
					&trace->acknowledgments[0]);
	if (err)
		goto quarantine;
	trace->completed = 1;

	err = imem->watchdog_ready(imem->watchdog_context);
	if (err)
		goto quarantine;
	for (i = 1; i < ARRAY_SIZE(quark_preparation_acks); i++) {
		err = hsan_fermion_prepare_request(regs + quark_preparation_controls[i]);
		if (err)
			goto quarantine;
	}
	for (i = 1; i < ARRAY_SIZE(quark_preparation_acks); i++) {
		err = hsan_fermion_prepare_wait(regs + quark_preparation_acks[i],
						&trace->acknowledgments[i]);
		if (err)
			goto quarantine;
		trace->completed++;
	}

	err = hsan_fermion_imem_snapshot(imem, &trace->final);
	if (err)
		goto quarantine;
	if (trace->final.clock_word != PREPARE_CLOCK_WORD ||
	    trace->final.reset_word != PREPARE_RESET_WORD || !trace->final.threads_sampled) {
		err = -EIO;
		goto quarantine;
	}
	err = hsan_fermion_prepare_sample(regs, trace->new_control);
	if (err)
		goto quarantine;
	if (trace->new_control[3] || trace->new_control[4] ||
	    (trace->new_control[5] & QUARK_MODE_MASK) != QUARK_MODE_VALUE) {
		err = -EIO;
		goto quarantine;
	}
	return 0;

quarantine:
	imem->quarantined = true;
	return err;
}
