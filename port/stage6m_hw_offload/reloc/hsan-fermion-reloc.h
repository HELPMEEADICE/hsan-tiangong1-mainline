/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HSAN_FERMION_RELOC_H
#define HSAN_FERMION_RELOC_H

#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stddef.h>
#include <stdint.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#endif

#include "hsan-fermion-reloc-symbols.h"

#define HSAN_FERMION_WOE_IMEM_BYTES	0x11b80
#define HSAN_FERMION_THREADS		8

struct hsan_fermion_symbol_map {
	u32 values[HSAN_FERMION_SYMBOL_COUNT];
	u64 present;
};

extern const u32 hsan_fermion_thread_entry[HSAN_FERMION_THREADS];

/* Start with a zeroed map. Values are current hardware command addresses or constants. */
int hsan_fermion_set_symbol(struct hsan_fermion_symbol_map *map,
			    enum hsan_fermion_symbol symbol, u32 value);

/* Verify all write-side parity/ECC bits on a complete BE32 image in ordinary RAM. */
int hsan_fermion_verify_imem(const void *imem_be32, size_t length);

/*
 * Patch a mutable copy of the pinned WOE load segment in ordinary RAM.
 * Resolve the map using exclusively owned resources before calling. All
 * symbols, check bits and placeholders are checked before any byte is patched.
 */
int hsan_fermion_relocate(void *imem_be32, size_t length,
			 const struct hsan_fermion_symbol_map *map);

#endif
