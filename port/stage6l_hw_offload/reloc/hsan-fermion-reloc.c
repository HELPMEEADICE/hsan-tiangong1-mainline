// SPDX-License-Identifier: GPL-2.0-only
#ifdef __KERNEL__
#include <linux/errno.h>
#else
#include <errno.h>
#endif

#include "hsan-fermion-reloc.h"

#define LINE_WORDS	8
#define LINE_BYTES	(LINE_WORDS * sizeof(u32))
#define CHECK_MASK	0x3ffU

struct hsan_fermion_relocation {
	u16 pc;
	u8 symbol;
	u8 shift;
};

#include "hsan-fermion-reloc-data.h"

_Static_assert(HSAN_FERMION_SYMBOL_COUNT < 64, "symbol map requires a wider presence mask");

static u32 get_be32(const u8 *bytes)
{
	return ((u32)bytes[0] << 24) | ((u32)bytes[1] << 16) |
	       ((u32)bytes[2] << 8) | bytes[3];
}

static void put_be32(u8 *bytes, u32 value)
{
	bytes[0] = value >> 24;
	bytes[1] = value >> 16;
	bytes[2] = value >> 8;
	bytes[3] = value;
}

static void read_row(const u8 *image, u32 words[LINE_WORDS])
{
	unsigned int word;

	for (word = 0; word < LINE_WORDS; word++)
		words[word] = get_be32(image + word * sizeof(u32));
}

static u32 word_parity(u32 value)
{
	value ^= value >> 16;
	value ^= value >> 8;
	value ^= value >> 4;
	return (0x6996U >> (value & 0xf)) & 1;
}

static u32 check_bits(const u32 words[LINE_WORDS])
{
	u32 data[LINE_WORDS];
	u32 parity = 0;
	u32 ecc = 0;
	unsigned int bit, word;

	for (word = 0; word < LINE_WORDS; word += 2)
		parity ^= word_parity(words[word]) ^ word_parity(words[word + 1] >> 21);
	/* ECC scan begins at the parity bit, then proceeds in reverse word order. */
	data[0] = ((words[7] >> 9) & ~1U) | (words[6] << 23) | parity;
	for (word = 1; word < LINE_WORDS - 1; word++)
		data[word] = (words[7 - word] >> 9) | (words[6 - word] << 23);
	data[7] = words[0] >> 9;
	for (bit = 0; bit < sizeof(ecc_masks) / sizeof(ecc_masks[0]); bit++) {
		u32 fold = 0;

		for (word = 0; word < LINE_WORDS; word++)
			fold ^= ecc_masks[bit][word] & data[word];
		ecc |= word_parity(fold) << bit;
	}
	return parity << 9 | ecc;
}

int hsan_fermion_set_symbol(struct hsan_fermion_symbol_map *map,
			    enum hsan_fermion_symbol symbol, u32 value)
{
	if (!map || (unsigned int)symbol >= HSAN_FERMION_SYMBOL_COUNT)
		return -EINVAL;
	map->values[symbol] = value;
	map->present |= 1ULL << symbol;
	return 0;
}

int hsan_fermion_verify_imem(const void *imem_be32, size_t length)
{
	const u8 *image = imem_be32;
	size_t offset;

	if (!image || length != HSAN_FERMION_WOE_IMEM_BYTES)
		return -EINVAL;
	for (offset = 0; offset < length; offset += LINE_BYTES) {
		u32 words[LINE_WORDS];

		read_row(image + offset, words);
		if ((words[7] & CHECK_MASK) != check_bits(words))
			return -EBADMSG;
	}
	return 0;
}

int hsan_fermion_relocate(void *imem_be32, size_t length,
			 const struct hsan_fermion_symbol_map *map)
{
	const size_t count = sizeof(relocations) / sizeof(relocations[0]);
	u8 *image = imem_be32;
	size_t index;
	int err;

	if (!map || map->present != (1ULL << HSAN_FERMION_SYMBOL_COUNT) - 1)
		return -EINVAL;
	err = hsan_fermion_verify_imem(image, length);
	if (err)
		return err;
	for (index = 0; index < count; index++) {
		const u8 *lane = image + relocations[index].pc * 2 * sizeof(u32);
		u32 immediate = ((get_be32(lane) & 0x7fffU) << 1) | (get_be32(lane + sizeof(u32)) >> 31);

		if (immediate != 0xfefe)
			return -EBADMSG;
	}
	for (index = 0; index < count;) {
		unsigned int row = relocations[index].pc / 4;
		u8 *address = image + row * LINE_BYTES;
		u32 words[LINE_WORDS];
		unsigned int word;

		read_row(address, words);
		do {
			const struct hsan_fermion_relocation *reloc = &relocations[index];
			u32 immediate = (map->values[reloc->symbol] >> reloc->shift) & 0xffffU;
			unsigned int lane = (reloc->pc % 4) * 2;

			words[lane] = (words[lane] & ~0x7fffU) | (immediate >> 1);
			words[lane + 1] = (words[lane + 1] & 0x7fe00000U) | ((immediate & 1) << 31);
			index++;
		} while (index < count && relocations[index].pc / 4 == row);
		words[7] = (words[7] & ~CHECK_MASK) | check_bits(words);
		for (word = 0; word < LINE_WORDS; word++)
			put_be32(address + word * sizeof(u32), words[word]);
	}
	return 0;
}
