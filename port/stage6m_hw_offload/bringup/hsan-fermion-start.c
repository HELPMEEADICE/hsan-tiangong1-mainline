// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bitfield.h>
#include <linux/bits.h>
#include <linux/build_bug.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/io.h>
#include <linux/string.h>

#include "hsan-fermion-reloc.h"
#include "hsan-fermion-start.h"

#define QUARK_THREAD_START	0x1004
#define QUARK_THREAD_NPC	0x1008
#define QUARK_THREAD_ENTRY	0x100c
#define QUARK_THREAD_STATUS	0x1010
#define QUARK_THREAD_STRIDE	0x20
#define QUARK_COLD_STATUS	0x000c7fff
#define QUARK_PC_MASK		GENMASK(14, 0)
#define QUARK_STATE_MASK	GENMASK(19, 18)
#define QUARK_POLL_ATTEMPTS	50

static_assert(HSAN_FERMION_THREAD_COUNT == HSAN_FERMION_THREADS);

static bool hsan_fermion_thread_live(const struct hsan_fermion_imem_status *state,
				    unsigned int thread)
{
	u32 status = state->status[thread];
	u32 pc = FIELD_GET(QUARK_PC_MASK, status);
	u32 npc = state->pc[thread];

	/* The special cold PC is 0x7fff. A running NPC advances beyond entry. */
	return FIELD_GET(QUARK_STATE_MASK, status) && pc != QUARK_PC_MASK &&
	       !(npc & ~QUARK_PC_MASK) && npc != QUARK_PC_MASK;
}

int hsan_fermion_start(struct hsan_fermion_imem *imem,
		       int (*resources_ready)(void *context), void *context,
		       struct hsan_fermion_thread_sample *sample)
{
	struct hsan_fermion_imem_status state;
	unsigned int thread, attempt;
	void __iomem *regs;
	int err;

	if (!sample || !imem || !resources_ready)
		return -EINVAL;
	memset(sample, 0, sizeof(*sample));
	if (imem->quarantined)
		return -EIO;
	err = hsan_fermion_imem_snapshot(imem, &state);
	if (err)
		return err;
	if (!state.threads_sampled)
		return -EAGAIN;
	for (thread = 0; thread < HSAN_FERMION_THREAD_COUNT; thread++)
		if (state.status[thread] != QUARK_COLD_STATUS || state.pc[thread])
			return -EBUSY;
	err = resources_ready(context);
	if (err)
		return err;
	err = imem->watchdog_ready(imem->watchdog_context);
	if (err)
		return err;

	/* HBMB pending mask 1 selects module 0, with threads 0 to 7 in order. */
	for (thread = 0; thread < HSAN_FERMION_THREAD_COUNT; thread++) {
		u32 entry = hsan_fermion_thread_entry[thread];

		regs = imem->quark_regs + thread * QUARK_THREAD_STRIDE;
		if (readl(regs + QUARK_THREAD_STATUS) != QUARK_COLD_STATUS) {
			err = -EBUSY;
			goto fail;
		}
		sample->published |= BIT(thread);
		writel(1, regs + QUARK_THREAD_START);
		writel(entry, regs + QUARK_THREAD_ENTRY);
		sample->launch_npc[thread] = readl(regs + QUARK_THREAD_NPC);
		if (sample->launch_npc[thread] != entry) {
			err = -EIO;
			goto fail;
		}
		writel(1, regs + QUARK_THREAD_START);
	}

	for (attempt = 0; attempt < QUARK_POLL_ATTEMPTS; attempt++) {
		err = hsan_fermion_imem_snapshot(imem, &state);
		if (err)
			goto fail;
		if (!state.threads_sampled) {
			err = -EIO;
			goto fail;
		}
		sample->live = 0;
		for (thread = 0; thread < HSAN_FERMION_THREAD_COUNT; thread++) {
			sample->status[thread] = state.status[thread];
			sample->npc[thread] = state.pc[thread];
			if (hsan_fermion_thread_live(&state, thread))
				sample->live |= BIT(thread);
		}
		if (sample->live == GENMASK(HSAN_FERMION_THREAD_COUNT - 1, 0))
			return 0;
		usleep_range(1000, 2000);
	}
	err = -ETIMEDOUT;
fail:
	if (sample->published)
		imem->quarantined = true;
	return err;
}
