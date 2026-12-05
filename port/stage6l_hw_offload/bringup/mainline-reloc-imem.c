// SPDX-License-Identifier: GPL-2.0-only
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#include "hsan-fermion-reloc.h"
#include "mainline-layout.h"

#define CRG 0x14980000
#define WATCHDOG 0x10128000
#define QUARK 0x17000000
#define QUARK_IMEM 0x17100000
#define PAGE_BYTES 4096
#define IMEM_MAP_SIZE 0x12000
#define TIMELEFT "/sys/class/watchdog/watchdog0/timeleft"
#define DDR_NODE "/sys/firmware/devicetree/base/reserved-memory/fermion@99800000/"
#define IMEM_INPUT "/bin/fermion-unrelocated-imem.bin"
#define RELOCATED "/tmp/stage6l-fermion-relocated.bin"
#define VISIBLE "/tmp/stage6l-fermion-visible.bin"

static uint32_t get_be32(const uint8_t *data)
{
	return (uint32_t)data[0] << 24 | (uint32_t)data[1] << 16 |
	       (uint32_t)data[2] << 8 | data[3];
}

static void put_be32(uint8_t *data, uint32_t word)
{
	data[0] = word >> 24;
	data[1] = word >> 16;
	data[2] = word >> 8;
	data[3] = word;
}

static int load(const char *path, void *data, size_t size)
{
	FILE *file = fopen(path, "rb");
	int result;

	if (!file) {
		perror(path);
		return -1;
	}
	result = fread(data, 1, size, file) == size && fgetc(file) == EOF && !ferror(file);
	fclose(file);
	return result ? 0 : -1;
}

static int save(const char *path, const void *data, size_t size)
{
	FILE *file = fopen(path, "wbx");
	int result;

	if (!file) {
		perror(path);
		return -1;
	}
	result = fwrite(data, 1, size, file) == size;
	return fclose(file) || !result ? -1 : 0;
}

static int watchdog_ready(int fd)
{
	const volatile uint32_t *regs;
	uint32_t control, top;
	unsigned int left = 0;
	FILE *file;

	regs = mmap(NULL, PAGE_BYTES, PROT_READ, MAP_SHARED, fd, WATCHDOG);
	if (regs == MAP_FAILED)
		return -1;
	control = regs[0];
	top = regs[1];
	munmap((void *)regs, PAGE_BYTES);
	if (!(control & 1U) || top != 0x0fU || write(9, ".", 1) != 1)
		return -1;
	file = fopen(TIMELEFT, "r");
	if (!file)
		return -1;
	if (fscanf(file, "%u", &left) != 1)
		left = 0;
	fclose(file);
	printf("STAGE6L_WATCHDOG control=%#" PRIx32 " top=%#" PRIx32 " left=%u\n",
	       control, top, left);
	return left >= 40 ? 0 : -1;
}

static int threads_paused(int fd)
{
	const volatile uint32_t *regs;
	int ready;

	regs = mmap(NULL, PAGE_BYTES, PROT_READ, MAP_SHARED, fd, CRG);
	if (regs == MAP_FAILED)
		return -1;
	ready = regs[0x24 / 4] == 7U && regs[0x28 / 4] == 0x3fU;
	munmap((void *)regs, PAGE_BYTES);
	if (!ready)
		return -1;
	regs = mmap(NULL, 2 * PAGE_BYTES, PROT_READ, MAP_SHARED, fd, QUARK);
	if (regs == MAP_FAILED)
		return -1;
	ready = regs[0x18 / 4] == 1U && regs[0x28 / 4] == 1U && regs[0x30 / 4] == 1U;
	for (unsigned int thread = 0; thread < HSAN_FERMION_THREADS; thread++) {
		size_t base = (0x1000 + 0x20 * thread) / 4;
		uint32_t status = regs[base + 0x10 / 4];
		uint32_t npc = regs[base + 0x08 / 4];

		printf("STAGE6L_THREAD %u status=%#08" PRIx32 " npc=%#" PRIx32 "\n",
		       thread, status, npc);
		if (status != 0x000c7fffU || npc)
			ready = 0;
	}
	munmap((void *)regs, 2 * PAGE_BYTES);
	return ready ? 0 : -1;
}

static int prepare_image(uint8_t *image)
{
	struct hsan_fermion_symbol_map symbols = { 0 };
	uint8_t range[8];
	uint32_t ddr, length;

	if (load(DDR_NODE "reg", range, sizeof(range)) || access(DDR_NODE "no-map", F_OK))
		return -1;
	ddr = get_be32(range);
	length = get_be32(range + 4);
	if (ddr != 0x99800000 || length < HSAN_STAGE6L_DDR_USED || length > UINT32_MAX - ddr)
		return -1;
	for (unsigned int i = 0; i < HSAN_FERMION_SYMBOL_COUNT; i++) {
		uint32_t value = mainline_layout[i].offset;

		if (mainline_layout[i].ddr)
			value += ddr;
		if (hsan_fermion_set_symbol(&symbols, i, value))
			return -1;
	}
	printf("STAGE6L_LAYOUT ddr=%#" PRIx32 " reserved=%#" PRIx32 " used=%#x symbols=%u\n",
	       ddr, length, HSAN_STAGE6L_DDR_USED, (unsigned int)HSAN_FERMION_SYMBOL_COUNT);
	if (load(IMEM_INPUT, image, HSAN_FERMION_WOE_IMEM_BYTES) ||
	    hsan_fermion_relocate(image, HSAN_FERMION_WOE_IMEM_BYTES, &symbols) ||
	    hsan_fermion_verify_imem(image, HSAN_FERMION_WOE_IMEM_BYTES))
		return -1;
	return save(RELOCATED, image, HSAN_FERMION_WOE_IMEM_BYTES);
}

int main(void)
{
	static uint8_t image[HSAN_FERMION_WOE_IMEM_BYTES];
	static uint8_t visible[HSAN_FERMION_WOE_IMEM_BYTES];
	volatile uint32_t *regs;
	int fd, result = EXIT_FAILURE;
	size_t mismatches = 0;

	setvbuf(stdout, NULL, _IOLBF, 0);
	if (prepare_image(image))
		return result;
	fd = open("/dev/mem", O_RDWR | O_SYNC | O_CLOEXEC);
	if (fd < 0) {
		perror("open /dev/mem");
		return result;
	}
	if (watchdog_ready(fd) || threads_paused(fd))
		goto out;
	regs = mmap(NULL, IMEM_MAP_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, QUARK_IMEM);
	if (regs == MAP_FAILED)
		goto out;
	for (size_t index = 0; index < sizeof(image); index += 4)
		regs[index / 4] = get_be32(image + index);
	__sync_synchronize();
	for (size_t index = 0; index < sizeof(image); index += 4) {
		uint32_t observed = regs[index / 4];
		uint32_t expected = get_be32(image + index);

		if (index % 32 == 28)
			expected &= ~UINT32_C(0x1ff);
		put_be32(visible + index, observed);
		mismatches += observed != expected;
	}
	munmap((void *)regs, IMEM_MAP_SIZE);
	if (save(VISIBLE, visible, sizeof(visible)) || threads_paused(fd) || watchdog_ready(fd))
		goto out;
	printf("STAGE6L_IMEM visible_rows=%zu word_mismatches=%zu\n", sizeof(image) / 32, mismatches);
	if (!mismatches)
		result = EXIT_SUCCESS;
out:
	close(fd);
	return result;
}
