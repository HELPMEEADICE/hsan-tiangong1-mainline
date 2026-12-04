/* Read documented Wi-Fi windows and DDR through a read-only /dev/mem map. */
#define _FILE_OFFSET_BITS 64
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

struct window {
	uint64_t start;
	uint64_t end;
};

static const struct window windows[] = {
	{ 0x23000000, 0x230b0000 }, /* WCPU TCM ACP alias */
	{ 0x24000000, 0x240a0000 }, /* WCPU Packet RAM ACP alias */
	{ 0x27000000, 0x27400000 }, /* Wi-Fi reserved DDR ACP alias */
	{ 0x80200000, 0xa0000000 }, /* Host DMA */
};

static uint64_t parse(const char *arg)
{
	char *end;
	uint64_t value;

	errno = 0;
	value = strtoull(arg, &end, 0);
	if (errno || end == arg || *end || *arg == '-') {
		fprintf(stderr, "Invalid integer: %s\n", arg);
		exit(EXIT_FAILURE);
	}
	return value;
}

static int allowed(uint64_t address, size_t length)
{
	for (size_t i = 0; i < sizeof(windows) / sizeof(*windows); i++) {
		if (address >= windows[i].start && address < windows[i].end &&
		    length <= windows[i].end - address)
			return 1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	uint32_t words[1024];
	const volatile uint32_t *source;
	uint64_t address, length, base;
	size_t skip, map_length;
	void *mapping;
	long page_size;
	int fd, status = EXIT_FAILURE;

	if (argc != 3) {
		fprintf(stderr, "Usage: wcpu-mem ALIGNED_ADDRESS ALIGNED_BYTES > RAM_FILE\n");
		return EXIT_FAILURE;
	}
	address = parse(argv[1]);
	length = parse(argv[2]);
	if (!length || length > 0x400000 || ((address | length) & 3) || !allowed(address, length)) {
		fprintf(stderr, "Read is outside the allowed Wi-Fi or DDR window\n");
		return EXIT_FAILURE;
	}
	page_size = sysconf(_SC_PAGESIZE);
	if (page_size <= 0) {
		perror("page size");
		return EXIT_FAILURE;
	}
	base = address - address % page_size;
	skip = address - base;
	map_length = skip + length;
	fd = open("/dev/mem", O_RDONLY | O_SYNC);
	if (fd < 0) {
		perror("open /dev/mem");
		return EXIT_FAILURE;
	}
	mapping = mmap(NULL, map_length, PROT_READ, MAP_SHARED, fd, (off_t)base);
	close(fd);
	if (mapping == MAP_FAILED) {
		perror("mmap /dev/mem");
		return EXIT_FAILURE;
	}
	source = (const volatile uint32_t *)((const uint8_t *)mapping + skip);
	for (size_t offset = 0; offset < length;) {
		size_t size = length - offset;

		if (size > sizeof(words))
			size = sizeof(words);
		for (size_t i = 0; i < size / sizeof(*words); i++)
			words[i] = *source++;
		if (fwrite(words, 1, size, stdout) != size)
			goto out;
		offset += size;
	}
	if (!fflush(stdout))
		status = EXIT_SUCCESS;
out:
	munmap(mapping, map_length);
	return status;
}
