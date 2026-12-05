// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bitops.h>
#include <linux/errno.h>
#include <linux/io.h>
#include <linux/limits.h>
#include <linux/lockdep.h>
#include <linux/string.h>

#include "hsan-fermion-imem.h"

#define LSW_FERMION_CLOCK	BIT(0)
#define LSW_FERMION_RESET_N	GENMASK(1, 0)
#define QUARK_READY_0		0x018
#define QUARK_READY_1		0x028
#define QUARK_READY_2		0x030
#define QUARK_PC		0x1008
#define QUARK_THREAD_STATUS	0x1010
#define QUARK_THREAD_STRIDE	0x20
#define QUARK_THREAD_STATE	GENMASK(19, 18)
#define QUARK_IMEM_LINE_BYTES	0x20

/*
 * Immutable stock hi_fermion_fw_woe.bin file offset 0x1ac (IMEM +0x20).
 * These are BE32 source words converted to the write values of hi_load_fw.
 * This line contains no relocations and passes the stock 247-bit ECC check.
 */
static const u32 probe_line[HSAN_FERMION_IMEM_LINE_WORDS] = {
	0xc1070200, 0x8a600000, 0xf11a0004, 0x00000000,
	0x00010000, 0x00000000, 0x00010000, 0x0000038a,
};

static bool hsan_fermion_imem_blank(void __iomem *base)
{
	unsigned int word;

	for (word = 0; word < HSAN_FERMION_IMEM_LINE_WORDS; word++)
		if (readl(base + word * sizeof(u32)))
			return false;
	return true;
}

static void hsan_fermion_imem_read_line(void __iomem *base, u32 *words)
{
	unsigned int word;

	for (word = 0; word < HSAN_FERMION_IMEM_LINE_WORDS; word++)
		words[word] = readl(base + word * sizeof(u32));
}

static void hsan_fermion_imem_write_line(void __iomem *base, const u32 *words)
{
	unsigned int word;

	for (word = 0; word < HSAN_FERMION_IMEM_LINE_WORDS; word++)
		writel(words[word], base + word * sizeof(u32));
}

int hsan_fermion_imem_snapshot(struct hsan_fermion_imem *imem,
			       struct hsan_fermion_imem_status *status)
{
	unsigned int thread;
	int err;

	memset(status, 0, sizeof(*status));
	status->write_gate = -EINVAL;
	if (!imem->owner_lock || !imem->lsw_crg || !imem->quark_regs ||
	    !imem->quark_mem || !imem->watchdog_ready)
		return status->write_gate;
	lockdep_assert_held(imem->owner_lock);

	status->clock_word = readl(imem->lsw_crg);
	status->reset_word = readl(imem->lsw_crg + sizeof(u32));
	if (status->clock_word == U32_MAX || status->reset_word == U32_MAX) {
		status->write_gate = -EIO;
		return status->write_gate;
	}
	if (!(status->clock_word & LSW_FERMION_CLOCK) ||
	    (status->reset_word & LSW_FERMION_RESET_N) != LSW_FERMION_RESET_N) {
		status->write_gate = -EAGAIN;
		return status->write_gate;
	}
	err = imem->watchdog_ready(imem->watchdog_context);
	if (err) {
		status->write_gate = err;
		return err;
	}

	status->ready[0] = readl(imem->quark_regs + QUARK_READY_0);
	status->ready[1] = readl(imem->quark_regs + QUARK_READY_1);
	status->ready[2] = readl(imem->quark_regs + QUARK_READY_2);
	status->quark_sampled = true;
	for (thread = 0; thread < ARRAY_SIZE(status->ready); thread++) {
		if (status->ready[thread] == U32_MAX || !(status->ready[thread] & BIT(0))) {
			status->write_gate = -EAGAIN;
			return 0;
		}
	}
	for (thread = 0; thread < HSAN_FERMION_THREAD_COUNT; thread++) {
		void __iomem *base = imem->quark_regs + thread * QUARK_THREAD_STRIDE;

		status->status[thread] = readl(base + QUARK_THREAD_STATUS);
		status->pc[thread] = readl(base + QUARK_PC);
	}
	status->threads_sampled = true;
	for (thread = 0; thread < HSAN_FERMION_THREAD_COUNT; thread++) {
		if ((status->status[thread] & QUARK_THREAD_STATE) || status->pc[thread] == U32_MAX) {
			status->write_gate = -EBUSY;
			return 0;
		}
	}
	status->write_gate = imem->quarantined ? -EIO : 0;
	return 0;
}

static int hsan_fermion_imem_recheck(struct hsan_fermion_imem *imem,
				     const struct hsan_fermion_imem_status *first,
				     struct hsan_fermion_imem_status *later)
{
	int err = hsan_fermion_imem_snapshot(imem, later);

	if (err)
		return err;
	if (later->write_gate)
		return later->write_gate;
	if (memcmp(first->status, later->status, sizeof(first->status)) ||
	    memcmp(first->pc, later->pc, sizeof(first->pc)))
		return -EBUSY;
	return 0;
}

int hsan_fermion_imem_probe(struct hsan_fermion_imem *imem,
			    struct hsan_fermion_imem_trace *trace)
{
	void __iomem *line;
	int err;

	memset(trace, 0, sizeof(*trace));
	memcpy(trace->expected, probe_line, sizeof(probe_line));
	err = hsan_fermion_imem_snapshot(imem, &trace->initial);
	if (err)
		return err;
	if (trace->initial.write_gate)
		return trace->initial.write_gate;

	line = imem->quark_mem + HSAN_FERMION_IMEM_TEST_OFFSET;
	hsan_fermion_imem_read_line(line, trace->original);
	if (memchr_inv(trace->original, 0, sizeof(trace->original)) ||
	    !hsan_fermion_imem_blank(line - QUARK_IMEM_LINE_BYTES) ||
	    !hsan_fermion_imem_blank(line + QUARK_IMEM_LINE_BYTES))
		return -EBUSY;
	err = hsan_fermion_imem_recheck(imem, &trace->initial, &trace->before_write);
	if (err)
		return err;

	trace->wrote_line = true;
	hsan_fermion_imem_write_line(line, probe_line);
	hsan_fermion_imem_read_line(line, trace->observed);
	trace->compared = !memcmp(trace->observed, probe_line, sizeof(probe_line));
	trace->neighbors_intact = hsan_fermion_imem_blank(line - QUARK_IMEM_LINE_BYTES) &&
				  hsan_fermion_imem_blank(line + QUARK_IMEM_LINE_BYTES);
	err = hsan_fermion_imem_recheck(imem, &trace->initial, &trace->before_restore);
	if (err || !trace->neighbors_intact)
		goto quarantine;

	trace->wrote_restore = true;
	hsan_fermion_imem_write_line(line, trace->original);
	hsan_fermion_imem_read_line(line, trace->restored);
	err = hsan_fermion_imem_recheck(imem, &trace->initial, &trace->after_restore);
	if (err || !trace->compared ||
	    memcmp(trace->restored, trace->original, sizeof(trace->restored)) ||
	    !hsan_fermion_imem_blank(line - QUARK_IMEM_LINE_BYTES) ||
	    !hsan_fermion_imem_blank(line + QUARK_IMEM_LINE_BYTES))
		goto quarantine;
	return 0;

quarantine:
	imem->quarantined = true;
	return -EIO;
}
