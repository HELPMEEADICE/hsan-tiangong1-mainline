/* SPDX-License-Identifier: GPL-2.0-only */
/* Replay only the original Quark cold initialization in a CPU RAM image. */
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define PAGE_SIZE 4096U
#define CRG 0x14980000
#define QUARK 0x17000000
#define WATCHDOG 0x10128000
#define TIMELEFT "/sys/class/watchdog/watchdog0/timeleft"
#define IMEM 0x17100000
#define IMEM_SIZE 0x11b80U
#define IMEM_MAP_SIZE 0x12000U
#define THREADS 8U
#define IMEM_INPUT "/bin/fermion-unrelocated-imem.bin"
#define IMEM_READBACK "/tmp/stage6k-fermion-imem.bin"

static volatile uint32_t *map_page(int fd, off_t address, int prot)
{
	void *page = mmap(NULL, PAGE_SIZE, prot, MAP_SHARED, fd, address);

	if (page == MAP_FAILED) {
		perror("Fermion MMIO map");
		return NULL;
	}
	return page;
}

static uint32_t read_word(volatile const uint32_t *p, unsigned int offset)
{
	return p[offset / sizeof(*p)];
}

static void write_word(volatile uint32_t *p, unsigned int offset, uint32_t value)
{
	printf("FERMION_INIT_WRITE +0x%02x 0x%08" PRIx32 "\n", offset, value);
	p[offset / sizeof(*p)] = value;
	/* Order the device write against subsequent status loads. */
	__sync_synchronize();
}

static int wait_ready(volatile const uint32_t *p, unsigned int offset)
{
	const struct timespec delay = { .tv_nsec = 1000000L };
	uint32_t value;
	unsigned int i;

	for (i = 0; i < 50; i++) {
		value = read_word(p, offset);
		if (value & 1U)
			break;
		nanosleep(&delay, NULL);
	}
	printf("FERMION_INIT_READY +0x%02x 0x%08" PRIx32 " sample=%u\n", offset, value, i);
	return (value & 1U) ? 0 : -1;
}

static int confirm_watchdog(int fd)
{
	volatile uint32_t *p = map_page(fd, WATCHDOG, PROT_READ);
	unsigned int timeleft = 0;
	uint32_t cr, torr;
	FILE *left;

	if (!p)
		return -1;
	cr = read_word(p, 0);
	torr = read_word(p, 4);
	munmap((void *)p, PAGE_SIZE);
	if (!(cr & 1U) || torr != 0x0fU || write(9, ".", 1) != 1)
		return -1;
	left = fopen(TIMELEFT, "r");
	if (!left)
		return -1;
	if (fscanf(left, "%u", &timeleft) != 1)
		timeleft = 0;
	fclose(left);
	printf("FERMION_INIT_WATCHDOG CR=0x%08" PRIx32 " TORR=0x%08" PRIx32 " left=%u\n", cr, torr, timeleft);
	return timeleft >= 40 ? 0 : -1;
}

static int prepare(volatile uint32_t *p)
{
	const unsigned int offsets[] = { 0x14, 0x18, 0x24, 0x28, 0x2c, 0x30, 0x50, 0x54, 0x58 };
	const uint32_t mode_mask = UINT32_C(3) << 24;
	uint32_t word, expected;

	for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++)
		printf("FERMION_INIT_BEFORE +0x%02x 0x%08" PRIx32 "\n", offsets[i], read_word(p, offsets[i]));
	if ((read_word(p, 0x14) | read_word(p, 0x18) | read_word(p, 0x24) |
	     read_word(p, 0x28) | read_word(p, 0x2c) | read_word(p, 0x30)) & 1U) {
		fputs("Fermion cold initialization controls were already active\n", stderr);
		return -1;
	}
	word = read_word(p, 0x58);
	expected = (word & ~mode_mask) | (UINT32_C(1) << 24);
	write_word(p, 0x58, expected);
	if (read_word(p, 0x58) != expected)
		return -1;
	write_word(p, 0x50, 0);
	write_word(p, 0x54, 0);
	if (read_word(p, 0x50) || read_word(p, 0x54))
		return -1;
	write_word(p, 0x14, read_word(p, 0x14) | 1U);
	if (wait_ready(p, 0x18))
		return -1;
	write_word(p, 0x24, read_word(p, 0x24) | 1U);
	write_word(p, 0x2c, read_word(p, 0x2c) | 1U);
	if (wait_ready(p, 0x28) || wait_ready(p, 0x30))
		return -1;
	puts("FERMION_INIT_READY_ALL");
	return 0;
}

static int check_unstarted(int fd, uint32_t npc[THREADS])
{
	volatile const uint32_t *p = map_page(fd, QUARK, PROT_READ);
	int status;

	if (!p)
		return -1;
	status = (read_word(p, 0x18) & read_word(p, 0x28) & read_word(p, 0x30)) & 1U;
	munmap((void *)p, PAGE_SIZE);
	if (!status)
		return -1;
	p = map_page(fd, QUARK + PAGE_SIZE, PROT_READ);
	if (!p)
		return -1;
	for (unsigned int thread = 0; thread < THREADS; thread++) {
		unsigned int base = thread * 0x20;
		uint32_t state_and_pc = read_word(p, base + 0x10);

		npc[thread] = read_word(p, base + 0x08);
		printf("FERMION_IMEM_THREAD %u status=0x%08" PRIx32 " npc=0x%08" PRIx32 "\n",
		       thread, state_and_pc, npc[thread]);
		if (state_and_pc != 0x000c7fffU)
			status = 0;
	}
	munmap((void *)p, PAGE_SIZE);
	return status ? 0 : -1;
}

static int load_unrelocated_imem(int fd)
{
	static uint32_t image[IMEM_SIZE / sizeof(uint32_t)];
	static uint32_t captured[IMEM_SIZE / sizeof(uint32_t)];
	uint32_t npc_before[THREADS], npc_prewrite[THREADS], npc_after[THREADS];
	volatile uint32_t *p;
	FILE *file;
	size_t mismatches = 0;
	size_t hidden_ecc = 0;
	int result;

	file = fopen(IMEM_INPUT, "rb");
	if (!file)
		return -1;
	result = fread(image, 1, sizeof(image), file) == sizeof(image) && fgetc(file) == EOF && !ferror(file);
	fclose(file);
	if (!result || check_unstarted(fd, npc_before) || check_unstarted(fd, npc_prewrite) ||
	    memcmp(npc_before, npc_prewrite, sizeof(npc_before)))
		return -1;
	if (confirm_watchdog(fd))
		return -1;
	p = mmap(NULL, IMEM_MAP_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, IMEM);
	if (p == MAP_FAILED) {
		perror("map Fermion IMEM");
		return -1;
	}
	/* The stock 32-bit loader converts the complete big-endian load section. */
	for (size_t i = 0; i < IMEM_SIZE / sizeof(uint32_t); i++)
		p[i] = __builtin_bswap32(image[i]);
	__sync_synchronize();
	for (size_t i = 0; i < IMEM_SIZE / sizeof(uint32_t); i++)
		captured[i] = __builtin_bswap32(p[i]);
	munmap((void *)p, IMEM_MAP_SIZE);
	if (check_unstarted(fd, npc_after) || memcmp(npc_before, npc_after, sizeof(npc_before))) {
		fputs("Fermion thread state changed during IMEM access\n", stderr);
		return -1;
	}
	file = fopen(IMEM_READBACK, "wbx");
	if (!file) {
		perror("open IMEM readback in RAM");
		return -1;
	}
	result = fwrite(captured, 1, sizeof(captured), file) == sizeof(captured);
	if (fclose(file) || !result) {
		perror("save IMEM readback in RAM");
		return -1;
	}
	for (size_t i = 0; i < IMEM_SIZE / sizeof(uint32_t); i++) {
		uint32_t expected = __builtin_bswap32(image[i]);
		uint32_t observed = __builtin_bswap32(captured[i]);

		if (expected == observed)
			continue;
		/* The read port omits the nine ECC bits from the final word of each line. */
		if (i % 8 == 7 && observed == (expected & ~UINT32_C(0x1ff))) {
			hidden_ecc++;
			continue;
		}
		if (++mismatches <= 16)
			printf("FERMION_IMEM_DIFF +0x%04zx expected=0x%08" PRIx32 " observed=0x%08" PRIx32 "\n",
			       i * sizeof(uint32_t), expected, observed);
	}
	if (mismatches) {
		printf("FERMION_IMEM_MISMATCH words=%zu\n", mismatches);
		return -1;
	}
	printf("FERMION_IMEM_VISIBLE_READBACK bytes=%u lines=%u ecc_hidden=%zu\n", IMEM_SIZE, IMEM_SIZE / 32U, hidden_ecc);
	return 0;
}

int main(int argc, char **argv)
{
	volatile uint32_t *p;
	uint32_t clock, reset;
	int result = EXIT_FAILURE;
	int fd, load;

	if (argc != 2 || (strcmp(argv[1], "--cold-prepare") && strcmp(argv[1], "--load-verified-imem")))
		return EXIT_FAILURE;
	load = !strcmp(argv[1], "--load-verified-imem");
	fd = open("/dev/mem", O_RDWR | O_SYNC | O_CLOEXEC);

	if (fd < 0) {
		perror("open /dev/mem for Fermion diagnostics");
		return EXIT_FAILURE;
	}
	setvbuf(stdout, NULL, _IOLBF, 0);
	p = map_page(fd, CRG, PROT_READ);
	if (!p)
		goto out;
	clock = read_word(p, 0x24);
	reset = read_word(p, 0x28);
	munmap((void *)p, PAGE_SIZE);
	if (clock != 0x07U || reset != 0x3fU || confirm_watchdog(fd))
		goto out;
	if (load) {
		if (!load_unrelocated_imem(fd))
			result = EXIT_SUCCESS;
		goto out;
	}
	p = map_page(fd, QUARK, PROT_READ | PROT_WRITE);
	if (!p)
		goto out;
	if (!prepare(p))
		result = EXIT_SUCCESS;
	munmap((void *)p, PAGE_SIZE);
out:
	close(fd);
	return result;
}
