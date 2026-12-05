/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HSAN_FERMION_PREPARE_H
#define HSAN_FERMION_PREPARE_H

#include "hsan-fermion-imem.h"

#define HSAN_FERMION_PREPARE_CONTROLS	6

struct hsan_fermion_prepare_trace {
	struct hsan_fermion_imem_status initial;
	struct hsan_fermion_imem_status final;
	/* In order +0x14, +0x24, +0x2c, +0x50, +0x54, +0x58. */
	u32 old_control[HSAN_FERMION_PREPARE_CONTROLS];
	u32 new_control[HSAN_FERMION_PREPARE_CONTROLS];
	u32 acknowledgments[3];
	u8 completed;
	bool wrote;
};

/*
 * Explicit cold-only operation for the confirmed HBMB600 CRG state.
 * Caller retains the Fermion owner lock and has independently verified CPU
 * mode (including no active Fermion users or thread launchers). This is the
 * original Quark-only preparation sequence. It touches neither thread
 * launch nor IMEM. A partial failure is quarantined until a RAM reboot.
 */
int hsan_fermion_prepare(struct hsan_fermion_imem *imem, bool cpu_mode_confirmed,
			  struct hsan_fermion_prepare_trace *trace);

#endif
