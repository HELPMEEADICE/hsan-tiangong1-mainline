/* SPDX-License-Identifier: GPL-2.0-only */
/* Stage 6d RAM-only MAC Global control comparison. */
#define _FILE_OFFSET_BITS 64
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define MAC_GLOBAL_BASE UINT32_C(0x26053000)
#define WATCHDOG "/sys/class/watchdog/watchdog0/"

static int watchdog_field(const char *path, const char *expected)
{
	char value[32];
	FILE *input = fopen(path, "r");
	int matches;

	if (!input)
		return 0;
	matches = fgets(value, sizeof(value), input) && !strcmp(value, expected);
	fclose(input);
	return matches;
}

int main(void)
{
	static const struct {
		unsigned int offset;
		uint32_t mask;
		uint32_t value;
	} settings[] = {
		{ 0x33c, 0x800, 0x800 },
		{ 0x340, 0x080, 0x000 },
	};
	volatile uint32_t *regs;
	int result = EXIT_FAILURE;
	int fd = open("/dev/mem", O_RDWR | O_SYNC);

	if (fd < 0) {
		perror("/dev/mem");
		return EXIT_FAILURE;
	}
	regs = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, MAC_GLOBAL_BASE);
	close(fd);
	if (regs == MAP_FAILED) {
		perror("MAC Global mmap");
		return EXIT_FAILURE;
	}
	for (size_t i = 0; i < sizeof(settings) / sizeof(settings[0]); i++) {
		const unsigned int index = settings[i].offset / sizeof(*regs);
		uint32_t before, after;

		if (!watchdog_field(WATCHDOG "state", "active\n") ||
		    !watchdog_field(WATCHDOG "timeout", "42\n")) {
			fprintf(stderr, "42-second watchdog is inactive\n");
			goto out;
		}
		before = regs[index];
		regs[index] = (before & ~settings[i].mask) | settings[i].value;
		__sync_synchronize();
		after = regs[index];
		printf("%08" PRIx32 " %08" PRIx32 " %08" PRIx32 "\n",
		       MAC_GLOBAL_BASE + settings[i].offset, before, after);
		if ((after & settings[i].mask) != settings[i].value)
			goto out;
	}
	result = EXIT_SUCCESS;
out:
	munmap((void *)regs, 4096);
	return result;
}
