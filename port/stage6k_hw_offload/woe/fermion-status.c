/* SPDX-License-Identifier: GPL-2.0-only */
/* Read only the HBMB 600 Fermion clock/reset and clocked Quark status. */
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#define PAGE_SIZE 4096U
#define LSW_CRG UINT32_C(0x14980000)
#define QUARK UINT32_C(0x17000000)

static volatile const uint32_t *map_page(int fd, uint32_t base)
{
	void *map = mmap(NULL, PAGE_SIZE, PROT_READ, MAP_SHARED, fd, (off_t)base);

	if (map == MAP_FAILED) {
		perror("map Fermion status");
		return NULL;
	}
	return map;
}

static uint32_t sample(volatile const uint32_t *page, uint32_t base, uint32_t offset)
{
	uint32_t value = page[offset / sizeof(uint32_t)];

	printf("FERMION 0x%08" PRIx32 " 0x%08" PRIx32 "\n", base + offset, value);
	return value;
}

int main(void)
{
	const unsigned int ready_offsets[] = { 0x18, 0x28, 0x30 };
	volatile const uint32_t *page;
	uint32_t clock, reset;
	bool ready = true;
	int result = EXIT_FAILURE;
	int fd = open("/dev/mem", O_RDONLY | O_SYNC | O_CLOEXEC);

	if (fd < 0) {
		perror("open /dev/mem read-only");
		return EXIT_FAILURE;
	}
	/* Persist each register in the serial log even if the next read stalls. */
	setvbuf(stdout, NULL, _IOLBF, 0);
	page = map_page(fd, LSW_CRG);
	if (!page)
		goto out;
	clock = sample(page, LSW_CRG, 0x24);
	reset = sample(page, LSW_CRG, 0x28);
	munmap((void *)page, PAGE_SIZE);
	if (!(clock & 1) || (reset & 3) != 3) {
		puts("FERMION_PREFLIGHT CLOCK_OR_RESET");
		result = EXIT_SUCCESS;
		goto out;
	}
	page = map_page(fd, QUARK);
	if (!page)
		goto out;
	for (size_t i = 0; i < sizeof(ready_offsets) / sizeof(ready_offsets[0]); i++)
		ready &= (sample(page, QUARK, ready_offsets[i]) & 1) != 0;
	munmap((void *)page, PAGE_SIZE);
	if (!ready) {
		puts("FERMION_PREFLIGHT INIT_INCOMPLETE");
		result = EXIT_SUCCESS;
		goto out;
	}
	page = map_page(fd, QUARK + PAGE_SIZE);
	if (!page)
		goto out;
	for (unsigned int pass = 0; pass < 2; pass++)
		for (unsigned int thread = 0; thread < 8; thread++)
			sample(page, QUARK + PAGE_SIZE, 0x10 + 0x20 * thread);
	munmap((void *)page, PAGE_SIZE);
	puts("FERMION_PREFLIGHT THREADS_SAMPLED");
	result = EXIT_SUCCESS;
out:
	close(fd);
	return result;
}
