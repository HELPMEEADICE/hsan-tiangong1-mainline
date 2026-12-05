// SPDX-License-Identifier: GPL-2.0-only
/* Qualify COP writes to the paused Fermion's private message SRAM. */
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define PAGE_BYTES 4096
#define WATCHDOG 0x10128000
#define CRG 0x14980000
#define QUARK 0x17000000
#define COP 0x17400000
#define SRAM 0x17500000
#define INACTIVE 0x000c7fff
#define SRAM_MESSAGE 0x80
#define BAND1_COMPLETION 0x998b4380U
#define MSDU_HEAD 0x998b8380U

static const struct timespec step = { .tv_nsec = 100000L };

static void write_word(volatile uint32_t *base, unsigned int offset, uint32_t value)
{
	base[offset / 4] = value;
	__sync_synchronize();
}

static int clear_bit(volatile const uint32_t *base, unsigned int offset)
{
	for (unsigned int i = 0; i < 20; i++) {
		if (!(base[offset / 4] & 1U))
			return 0;
		nanosleep(&step, NULL);
	}
	return -1;
}

static int verify_gate(int fd)
{
	volatile const uint32_t *p;
	int ready;

	p = mmap(NULL, PAGE_BYTES, PROT_READ, MAP_SHARED, fd, WATCHDOG);
	if (p == MAP_FAILED)
		return -1;
	ready = (p[0] & 1U) && p[1] == 0x0fU && write(9, ".", 1) == 1;
	munmap((void *)p, PAGE_BYTES);
	if (!ready)
		return -1;
	p = mmap(NULL, PAGE_BYTES, PROT_READ, MAP_SHARED, fd, CRG);
	if (p == MAP_FAILED)
		return -1;
	ready = p[0x24 / 4] == 7U && p[0x28 / 4] == 0x3fU;
	munmap((void *)p, PAGE_BYTES);
	if (!ready)
		return -1;
	p = mmap(NULL, PAGE_BYTES * 2, PROT_READ, MAP_SHARED, fd, QUARK);
	if (p == MAP_FAILED)
		return -1;
	ready = p[0x18 / 4] == 1U && p[0x28 / 4] == 1U && p[0x30 / 4] == 1U &&
		!p[0x634 / 4];
	for (unsigned int i = 0; i < 8; i++) {
		unsigned int base = 0x1000 + 0x20 * i;

		if (p[(base + 0x10) / 4] != INACTIVE || p[(base + 0x08) / 4])
			ready = 0;
	}
	munmap((void *)p, PAGE_BYTES * 2);
	return ready ? 0 : -1;
}

static int request(volatile uint32_t *p, const uint32_t words[10], uint32_t opcode)
{
	if (p[0x1010 / 4])
		return -1;
	for (unsigned int i = 0; i < 10; i++)
		write_word(p, 0x1118 + 4 * i, words[i]);
	write_word(p, 0x1014, opcode);
	write_word(p, 0x1010, 1);
	return clear_bit(p, 0x1010);
}

static int transfer(volatile uint32_t *p, unsigned int index, uint32_t value,
		    uint32_t opcode, uint32_t *reply)
{
	uint32_t words[10] = { 0x01000000U + SRAM_MESSAGE + 4 * index, 2U << 16, value };
	uint32_t status;

	if (request(p, words, opcode))
		return -1;
	status = p[0x1140 / 4];
	*reply = p[0x1200 / 4];
	printf("STAGE6L_COP_SENT index=%u opcode=%#x command=%#08" PRIx32 " data=%#08" PRIx32
	       " status=%#08" PRIx32 " reply=%#08" PRIx32 "\n",
	       index, opcode, words[0], value, status, *reply);
	return status & 0xf0U ? -1 : 0;
}

static int check_word(volatile uint32_t *cop, volatile const uint32_t *sram,
		      unsigned int index, uint32_t expected)
{
	uint32_t reply, observed;

	if (transfer(cop, index, 0, 0x11U, &reply))
		return -1;
	observed = sram[SRAM_MESSAGE / 4 + index];
	printf("STAGE6L_COP_CHECK index=%u expected=%#08" PRIx32 " reply=%#08" PRIx32
	       " memory=%#08" PRIx32 "\n", index, expected, reply, observed);
	/* COP command replies use the logical word; raw A9 SRAM presents BE32. */
	return reply == expected && __builtin_bswap32(observed) == expected ? 0 : -1;
}

static int write_completion(volatile uint32_t *cop, const uint32_t values[2])
{
	uint32_t words[10] = { BAND1_COMPLETION, 3U << 16, values[1], values[0] };
	uint32_t status;

	if (request(cop, words, 0x211U))
		return -1;
	status = cop[0x1140 / 4];
	return status & 0xf0U ? -1 : 0;
}

static int qualify_completion(int fd, volatile uint32_t *cop)
{
	uint32_t pattern[2] = { MSDU_HEAD, 0 };
	uint32_t before[2], after[2];
	volatile const uint32_t *page, *slot;
	int matched, result = -1;

	page = mmap(NULL, PAGE_BYTES, PROT_READ, MAP_SHARED, fd,
		    BAND1_COMPLETION & ~(PAGE_BYTES - 1));
	if (page == MAP_FAILED)
		return -1;
	slot = page + ((BAND1_COMPLETION & (PAGE_BYTES - 1)) / 4);
	before[0] = slot[0];
	before[1] = slot[1];
	if (write_completion(cop, pattern))
		goto out;
	after[0] = slot[0];
	after[1] = slot[1];
	printf("STAGE6L_COP_COMPLETION expected=%08" PRIx32 ",%08" PRIx32
	       " a9=%08" PRIx32 ",%08" PRIx32 "\n",
	       pattern[0], pattern[1], after[0], after[1]);
	matched = after[0] == pattern[0] && after[1] == pattern[1];
	if (write_completion(cop, before))
		goto out;
	if (matched && slot[0] == before[0] && slot[1] == before[1]) {
		puts("STAGE6L_COP_COMPLETION_RESTORED");
		result = 0;
	}
out:
	munmap((void *)page, PAGE_BYTES);
	return result;
}

int main(void)
{
	static const uint32_t pattern[] = {
		0x6b00232a, 0x6b11232a, 0x6b22232a, 0x6b33232a,
		0x6b44232a, 0x6b55232a, 0x6b66232a, 0x6b77232a,
	};
	volatile uint32_t *cop, *sram;
	uint32_t neighbor_before, neighbor_after, saved[8], reply;
	int fd, result = EXIT_FAILURE;

	setvbuf(stdout, NULL, _IOLBF, 0);
	fd = open("/dev/mem", O_RDWR | O_SYNC | O_CLOEXEC);
	if (fd < 0)
		return result;
	if (verify_gate(fd))
		goto close_mem;
	cop = mmap(NULL, 2 * PAGE_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, COP);
	if (cop == MAP_FAILED)
		goto close_mem;
	sram = mmap(NULL, PAGE_BYTES, PROT_READ, MAP_SHARED, fd, SRAM);
	if (sram == MAP_FAILED)
		goto unmap_cop;
	if (cop[0x1000 / 4] || cop[0x1010 / 4] || verify_gate(fd))
		goto unmap_sram;

	write_word(cop, 0x1000, 1);
	if (clear_bit(cop, 0x1000))
		goto unmap_sram;
	write_word(cop, 0x1224, 0x80000000U);
	write_word(cop, 0x1220, 0);
	write_word(cop, 0x1228, 1);
	write_word(cop, 0x161c, 0);
	write_word(cop, 0x1008, 0x19800000U);
	write_word(cop, 0x100c, 0x19c00000U);
	if (cop[0x1008 / 4] != 0x19800000U || cop[0x100c / 4] != 0x19c00000U)
		goto unmap_sram;
	/* Cold COP reset can clear SRAM left over from the previous RAM boot. */
	neighbor_before = sram[SRAM_MESSAGE / 4 - 1];
	neighbor_after = sram[SRAM_MESSAGE / 4 + 8];
	for (unsigned int i = 0; i < 8; i++)
		saved[i] = __builtin_bswap32(sram[SRAM_MESSAGE / 4 + i]);
	for (unsigned int i = 0; i < 8; i++)
		if (check_word(cop, sram, i, saved[i]))
			goto unmap_sram;
	for (unsigned int i = 0; i < 8; i++)
		if (transfer(cop, i, pattern[i], 0x211U, &reply) ||
		    check_word(cop, sram, i, pattern[i]))
			goto unmap_sram;
	for (unsigned int i = 0; i < 8; i++)
		if (transfer(cop, i, saved[i], 0x211U, &reply) ||
		    check_word(cop, sram, i, saved[i]))
			goto unmap_sram;
	if (sram[SRAM_MESSAGE / 4 - 1] != neighbor_before ||
	    sram[SRAM_MESSAGE / 4 + 8] != neighbor_after || verify_gate(fd))
		goto unmap_sram;
	puts("STAGE6L_COP_SRAM_MATCH 8 words verified and restored; Quark paused");
	if (qualify_completion(fd, cop) || verify_gate(fd))
		goto unmap_sram;
	result = EXIT_SUCCESS;
unmap_sram:
	munmap((void *)sram, PAGE_BYTES);
unmap_cop:
	munmap((void *)cop, 2 * PAGE_BYTES);
close_mem:
	close(fd);
	return result;
}
