// SPDX-License-Identifier: GPL-2.0-only
/* HBMB Stage 3 board checks. The write-open test never writes an fd. */
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <mtd/mtd-user.h>

enum { partitions = 11, page_size = 2048, oob_size = 128, pstore_size = 524288 };

static void fail(const char *what)
{
	perror(what);
	exit(EXIT_FAILURE);
}

static unsigned int check_partition(unsigned int index)
{
	struct mtd_info_user info;
	unsigned int bad_blocks = 0;
	char path[32];
	int fd, write_errno;

	snprintf(path, sizeof(path), "/dev/mtd%u", index);
	fd = open(path, O_RDONLY);
	if (fd < 0)
		fail(path);
	if (ioctl(fd, MEMGETINFO, &info) < 0)
		fail("MEMGETINFO");
	if (info.type != MTD_NANDFLASH || (info.flags & MTD_WRITEABLE) ||
	    info.writesize != page_size || info.oobsize != oob_size ||
	    info.erasesize != 131072) {
		fprintf(stderr, "%s: unexpected flags or geometry\n", path);
		exit(EXIT_FAILURE);
	}

	for (int64_t pos = 0; pos < info.size; pos += info.erasesize) {
		int ret = ioctl(fd, MEMGETBADBLOCK, &pos);

		if (ret < 0)
			fail("MEMGETBADBLOCK");
		bad_blocks += ret != 0;
	}
	close(fd);
	fd = open(path, O_WRONLY);
	write_errno = errno;
	if (fd >= 0) {
		close(fd);
		fprintf(stderr, "%s: write open succeeded\n", path);
		exit(EXIT_FAILURE);
	}
	if (write_errno != EACCES && write_errno != EROFS)
		fail(path);
	printf("mtd%u flags=%#x size=%#x blocks=%u bad=%u write_open=%s (%d)\n",
	       index, info.flags, info.size, info.size / info.erasesize, bad_blocks,
	       write_errno == EACCES ? "EACCES" : "EROFS", write_errno);
	return bad_blocks;
}

static void check_pstore(void)
{
	uint8_t data[page_size];
	size_t total = 0;
	uint32_t crc = UINT32_MAX;
	int fd = open("/dev/mtd9ro", O_RDONLY);
	ssize_t len;

	if (fd < 0)
		fail("/dev/mtd9ro");
	while ((len = read(fd, data, sizeof(data))) > 0) {
		for (ssize_t i = 0; i < len; i++) {
			if (data[i] != 0xff) {
				fprintf(stderr, "pstore: non-FF byte at %#zx\n", total + i);
				exit(EXIT_FAILURE);
			}
			crc ^= data[i];
			for (unsigned int j = 0; j < 8; j++)
				crc = (crc >> 1) ^ (crc & 1 ? UINT32_C(0xedb88320) : 0);
		}
		total += len;
	}
	if (len < 0)
		fail("pstore read");
	close(fd);
	crc ^= UINT32_MAX;
	printf("pstore bytes=%zu all_ff=yes crc32=%08" PRIx32 "\n", total, crc);
	if (total != pstore_size || crc != UINT32_C(0x504bf849))
		exit(EXIT_FAILURE);
}

static void dump_rootfs_header(off_t offset, size_t size)
{
	uint8_t data[96];
	int fd = open("/dev/mtd7ro", O_RDONLY);

	if (fd < 0)
		fail("/dev/mtd7ro");
	ssize_t len = pread(fd, data, size, offset);
	if (len < 0)
		fail("rootfsa pread");
	close(fd);
	if ((size_t)len != size) {
		fprintf(stderr, "rootfsa: short header read at %#jx\n", (uintmax_t)offset);
		exit(EXIT_FAILURE);
	}
	printf("rootfsa header 0x%jx ", (uintmax_t)offset);
	for (size_t i = 0; i < size; i++)
		printf("%02x", data[i]);
	putchar('\n');
}

static void dump_raw_page(const char *path, int erased)
{
	uint8_t data[page_size];
	uint8_t oob[oob_size];
	struct mtd_read_req req = {
		.len = sizeof(data),
		.ooblen = sizeof(oob),
		.usr_data = (uintptr_t)data,
		.usr_oob = (uintptr_t)oob,
		.mode = MTD_OPS_RAW,
	};
	int fd = open(path, O_RDONLY);

	if (fd < 0)
		fail(path);
	if (ioctl(fd, MEMREAD, &req) < 0)
		fail("MEMREAD raw");
	close(fd);
	printf("raw %s bytes=%u\n", path, page_size + oob_size);
	for (size_t i = 0; i < page_size + oob_size; i++) {
		uint8_t byte = i < page_size ? data[i] : oob[i - page_size];

		if (erased && byte != 0xff) {
			fprintf(stderr, "raw %s: non-FF byte at %#zx\n", path, i);
			exit(EXIT_FAILURE);
		}
		if (!erased)
			printf("%02x%s", byte, i % 32 == 31 ? "\n" : "");
	}
	if (erased)
		puts("raw erased page all_ff=yes");
}

int main(void)
{
	unsigned int bad_blocks = 0;

	for (unsigned int i = 0; i < partitions; i++)
		bad_blocks += check_partition(i);
	if (bad_blocks)
		return EXIT_FAILURE;
	check_pstore();
	dump_rootfs_header(0, 64);
	dump_rootfs_header(0x800, 64);
	dump_rootfs_header(0x41000, 96);
	dump_raw_page("/dev/mtd5ro", 0);
	dump_raw_page("/dev/mtd9ro", 1);
	return EXIT_SUCCESS;
}
