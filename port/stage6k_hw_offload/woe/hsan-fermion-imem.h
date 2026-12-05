/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HSAN_FERMION_IMEM_H
#define HSAN_FERMION_IMEM_H

#include <linux/compiler_types.h>
#include <linux/types.h>

#define HSAN_FERMION_THREAD_COUNT	8
#define HSAN_FERMION_IMEM_LINE_WORDS	8
#define HSAN_FERMION_IMEM_TEST_OFFSET	0x20

struct mutex;

struct hsan_fermion_imem {
	struct mutex *owner_lock;
	void __iomem *lsw_crg;
	void __iomem *quark_regs;
	void __iomem *quark_mem;
	int (*watchdog_ready)(void *context);
	void *watchdog_context;
	bool quarantined;
};

struct hsan_fermion_imem_status {
	u32 clock_word;
	u32 reset_word;
	u32 ready[3];
	u32 status[HSAN_FERMION_THREAD_COUNT];
	u32 pc[HSAN_FERMION_THREAD_COUNT];
	int write_gate;
	bool quark_sampled;
	bool threads_sampled;
};

struct hsan_fermion_imem_trace {
	struct hsan_fermion_imem_status initial;
	struct hsan_fermion_imem_status before_write;
	struct hsan_fermion_imem_status before_restore;
	struct hsan_fermion_imem_status after_restore;
	u32 original[HSAN_FERMION_IMEM_LINE_WORDS];
	u32 expected[HSAN_FERMION_IMEM_LINE_WORDS];
	u32 observed[HSAN_FERMION_IMEM_LINE_WORDS];
	u32 restored[HSAN_FERMION_IMEM_LINE_WORDS];
	bool wrote_line;
	bool compared;
	bool neighbors_intact;
	bool wrote_restore;
};

/*
 * Caller already exclusively owns the Fermion region and serializes access
 * with owner_lock, including clock management and every possible thread
 * launcher. Map the 8-byte LSW CRG window at 0x14980024, the stock quark_regs
 * resource at 0x17000000, and quark_mem at 0x17100000 as device MMIO.
 *
 * watchdog_ready must verify the active dw_wdt, TORR=0x0f (TOP 15), and
 * a successful recent feed through the watchdog owner. It must leave
 * enough budget for a bounded probe. The helper issues no watchdog or CRG
 * writes.
 *
 * Snapshot always preserves the raw CRG sample when resources are supplied.
 * It returns an error if Quark reads cannot be attempted. When the readiness
 * registers were read, write_gate separately reports initialization and HALT
 * status. The thread/PC bank is sampled only after all three ready bits are 1.
 */
int hsan_fermion_imem_snapshot(struct hsan_fermion_imem *imem,
			       struct hsan_fermion_imem_status *status);

/*
 * The opt-in probe compares one known cold line with an ECC-checked fixture
 * and restores its original bytes. It can quarantine the owner on failure
 * with an uncertain IMEM line. In that case keep the engine inactive and
 * use the already authorized RAM reboot boundary.
 */
int hsan_fermion_imem_probe(struct hsan_fermion_imem *imem,
			    struct hsan_fermion_imem_trace *trace);

#endif
