/* Read aligned 32-bit words without modifying device memory. */
#define _FILE_OFFSET_BITS 64
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static uint64_t number(const char *argument)
{
	char *end;
	uint64_t value;

	errno = 0;
	value = strtoull(argument, &end, 0);
	if (errno || end == argument || *end || *argument == '-') {
		fprintf(stderr, "invalid number: %s\n", argument);
		exit(EXIT_FAILURE);
	}
	return value;
}

int main(int argc, char **argv)
{
	uint64_t address, size, page_address;
	size_t displacement, mapping_size;
	volatile const uint32_t *words;
	int lut_scan;
	long page_size;
	void *mapping;
	int fd;

	if (argc != 3 && (argc != 4 || strcmp(argv[3], "lut"))) {
		fprintf(stderr, "usage: tx-peek ADDRESS SIZE [lut]\n");
		return EXIT_FAILURE;
	}
	lut_scan = argc == 4;
	address = number(argv[1]);
	size = number(argv[2]);
	if (address > UINT32_MAX || !size || size > 0x40000 ||
	    ((address | size) & 3U) || (lut_scan && (size & 31U)) ||
	    address + size - 1 > UINT32_MAX) {
		fprintf(stderr, "invalid aligned read range\n");
		return EXIT_FAILURE;
	}
	page_size = sysconf(_SC_PAGESIZE);
	if (page_size <= 0) {
		perror("page size");
		return EXIT_FAILURE;
	}
	page_address = address - address % (uint64_t)page_size;
	displacement = (size_t)(address - page_address);
	mapping_size = displacement + (size_t)size;
	fd = open("/dev/mem", O_RDONLY | O_SYNC);
	if (fd < 0) {
		perror("open /dev/mem");
		return EXIT_FAILURE;
	}
	mapping = mmap(NULL, mapping_size, PROT_READ, MAP_SHARED, fd,
		       (off_t)page_address);
	close(fd);
	if (mapping == MAP_FAILED) {
		perror("mmap /dev/mem");
		return EXIT_FAILURE;
	}
	words = (volatile const uint32_t *)((const uint8_t *)mapping + displacement);
	for (size_t offset = 0; offset < size;) {
		if (lut_scan && !(offset & 31U) &&
		    (!words[offset / 4] || !words[offset / 4 + 1])) {
			offset += 32;
			continue;
		}
		printf("%08" PRIx64 " %08" PRIx32 "\n", address + offset,
		       words[offset / 4]);
		offset += 4;
	}
	munmap(mapping, mapping_size);
	return fflush(stdout) == EOF ? EXIT_FAILURE : EXIT_SUCCESS;
}
