/* Read the HBMB PFE baseline after the Stage 6f PIE driver has initialized. */
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define WATCHDOG "/sys/class/watchdog/watchdog0/"

static int verify_watchdog(void)
{
	FILE *state = fopen(WATCHDOG "state", "r");
	FILE *timeout = fopen(WATCHDOG "timeout", "r");
	char value[16];
	unsigned int seconds;
	int valid = 0;

	if (state && timeout && fscanf(state, "%15s", value) == 1 &&
	    fscanf(timeout, "%u", &seconds) == 1)
		valid = !strcmp(value, "active") && seconds == 42;
	if (state)
		fclose(state);
	if (timeout)
		fclose(timeout);
	return valid;
}

static int dump_words(int fd, uint32_t addr, unsigned int count, uint32_t *first)
{
	const uint32_t page = addr & ~UINT32_C(0xfff);
	const unsigned int start = (addr - page) / sizeof(uint32_t);
	volatile const uint32_t *words;
	void *map;
	unsigned int i;

	map = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, (off_t)page);
	if (map == MAP_FAILED) {
		fprintf(stderr, "mmap 0x%08" PRIx32 ": %s\n", page, strerror(errno));
		return -1;
	}
	words = map;
	for (i = 0; i < count; i++) {
		uint32_t value = words[start + i];

		if (!i && first)
			*first = value;
		printf("0x%08" PRIx32 ": 0x%08" PRIx32 "\n", addr + 4 * i, value);
	}
	return munmap(map, 4096);
}

int main(void)
{
	uint32_t clocks, command, cpu_trap;
	int fd;
	int result = 1;

	if (!verify_watchdog()) {
		fputs("Expected active 42 s watchdog\n", stderr);
		return 1;
	}
	fd = open("/dev/mem", O_RDONLY | O_SYNC);
	if (fd < 0) {
		perror("open /dev/mem");
		return 1;
	}
	if (dump_words(fd, 0x14980024, 1, &clocks) || !(clocks & (1U << 2)))
		goto out;
	if (dump_words(fd, 0x16100120, 1, &command) || (command & (1U << 31)))
		goto out;
	if (dump_words(fd, 0x16150000, 16, &cpu_trap) || cpu_trap != 0x00100800)
		goto out;
	if (dump_words(fd, 0x15100504, 1, NULL) ||
	    dump_words(fd, 0x1510050c, 1, NULL) ||
	    dump_words(fd, 0x15100514, 1, NULL) ||
	    dump_words(fd, 0x16101100, 8, NULL) ||
	    dump_words(fd, 0x16150180, 8, NULL) ||
	    dump_words(fd, 0x161501c0, 8, NULL) ||
	    dump_words(fd, 0x16280068, 1, NULL) ||
	    dump_words(fd, 0x16280130, 4, NULL))
		goto out;
	result = 0;
out:
	close(fd);
	return result;
}
