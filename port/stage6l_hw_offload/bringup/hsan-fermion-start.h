/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HSAN_FERMION_START_H
#define HSAN_FERMION_START_H

#include "hsan-fermion-imem.h"

struct hsan_fermion_thread_sample {
	u32 launch_npc[HSAN_FERMION_THREAD_COUNT];
	u32 status[HSAN_FERMION_THREAD_COUNT];
	u32 npc[HSAN_FERMION_THREAD_COUNT];
	u8 published;
	u8 live;
};

/*
 * Hold imem->owner_lock. The caller owns the cold Quark and every resource
 * reachable by the qualified image. resources_ready must check publication
 * and hardware visibility of this image's COP, DMA, MQOE and MAC bindings,
 * with external queue producers kept stopped. It must also enforce exclusion
 * of other IMEM, mailbox and thread-register writers.
 *
 * The first launch write commits activation. On any subsequent error preserve
 * the mappings, keep producers stopped, and recover with a RAM reboot.
 */
int hsan_fermion_start(struct hsan_fermion_imem *imem,
		       int (*resources_ready)(void *context), void *context,
		       struct hsan_fermion_thread_sample *sample);

#endif
