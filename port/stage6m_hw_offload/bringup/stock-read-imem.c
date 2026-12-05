// SPDX-License-Identifier: GPL-2.0-only
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#define QUARK_IMEM 0x17100000
#define QUARK_IMEM_SIZE 0x11b80
#define QUARK_IMEM_MAP_SIZE 0x12000
#define WATCHDOG 0x10128000
#define PAGE_BYTES 4096

int main(void)
{
	static uint32_t image[QUARK_IMEM_SIZE / sizeof(uint32_t)];
	const volatile uint32_t *watchdog, *imem;
	int fd, rc = EXIT_FAILURE;

	fd = open("/dev/mem", O_RDONLY | O_SYNC | O_CLOEXEC);
	if (fd < 0) {
		perror("open /dev/mem");
		return rc;
	}
	watchdog = mmap(NULL, PAGE_BYTES, PROT_READ, MAP_SHARED, fd, WATCHDOG);
	if (watchdog == MAP_FAILED) {
		perror("map watchdog");
		goto out;
	}
	if (!(watchdog[0] & 1U) || watchdog[1] != 0x0fU || write(9, ".", 1) != 1) {
		munmap((void *)watchdog, PAGE_BYTES);
		goto out;
	}
	munmap((void *)watchdog, PAGE_BYTES);
	imem = mmap(NULL, QUARK_IMEM_MAP_SIZE, PROT_READ, MAP_SHARED, fd, QUARK_IMEM);
	if (imem == MAP_FAILED) {
		perror("map Quark IMEM");
		goto out;
	}
	for (size_t i = 0; i < sizeof(image) / sizeof(*image); i++)
		image[i] = __builtin_bswap32(imem[i]);
	munmap((void *)imem, QUARK_IMEM_MAP_SIZE);
	if (fwrite(image, 1, sizeof(image), stdout) == sizeof(image) && !fflush(stdout))
		rc = EXIT_SUCCESS;
out:
	close(fd);
	return rc;
}
