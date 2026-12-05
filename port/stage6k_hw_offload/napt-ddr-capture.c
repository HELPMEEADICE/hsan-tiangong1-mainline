// SPDX-License-Identifier: GPL-2.0-only
#define _FILE_OFFSET_BITS 64
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <unistd.h>

#define NAPT_DDR_BASE		UINT32_C(0x991aa000)
#define NAPT_DDR_END		UINT32_C(0x99403800)
#define NAPT_DDR_SIZE		(NAPT_DDR_END - NAPT_DDR_BASE)
#define NAPT_DDR_HEAD_BYTES	0x10000U
#define NAPT_DDR_BLOCK_BYTES	2048U
#define NAPT_DDR_ROW_BYTES	16U
#define NAPT_DDR_LABEL_MAX	48U
#define NAPT_DDR_MAX_ROWS	64U
#define NAPT_DDR_FILE_PREFIX	"stage6k-napt-ddr-"
#define NAPT_DDR_SUFFIX		".bin"
#define NAPT_DDR_NAME_BYTES	(sizeof(NAPT_DDR_FILE_PREFIX NAPT_DDR_SUFFIX) + NAPT_DDR_LABEL_MAX)
#define RAMFS_MAGIC		0x858458f6U
#define TMPFS_MAGIC		0x01021994U

_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "HBMB snapshots contain LE32 words");
_Static_assert(NAPT_DDR_SIZE == (32 + 1171) * NAPT_DDR_BLOCK_BYTES, "IPv4 DDR geometry");

static int snapshot_name(char name[NAPT_DDR_NAME_BYTES], const char *label)
{
	const char alphabet[] = "abcdefghijklmnopqrstuvwxyz0123456789-_";
	size_t length = strlen(label);

	if (!length || length > NAPT_DDR_LABEL_MAX || strspn(label, alphabet) != length) {
		fprintf(stderr, "Invalid snapshot label: %s\n", label);
		return -1;
	}
	snprintf(name, NAPT_DDR_NAME_BYTES, NAPT_DDR_FILE_PREFIX "%s" NAPT_DDR_SUFFIX, label);
	return 0;
}

static int open_tmp(void)
{
	struct statfs fs;
	int fd = open("/tmp", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);

	if (fd < 0) {
		perror("/tmp");
		return -1;
	}
	if (fstatfs(fd, &fs) < 0) {
		perror("fstatfs /tmp");
		close(fd);
		return -1;
	}
	if ((unsigned long)fs.f_type != RAMFS_MAGIC &&
	    (unsigned long)fs.f_type != TMPFS_MAGIC) {
		fputs("Expected /tmp on a RAM filesystem\n", stderr);
		close(fd);
		return -1;
	}
	return fd;
}

static int write_all(int fd, const void *buffer, size_t length)
{
	const unsigned char *position = buffer;

	while (length) {
		ssize_t written = write(fd, position, length);

		if (written < 0 && errno == EINTR)
			continue;
		if (written <= 0) {
			if (!written)
				errno = EIO;
			return -1;
		}
		position += written;
		length -= written;
	}
	return 0;
}

static int save_snapshot(int dir, const char *name)
{
	const volatile uint32_t *words;
	uint32_t block[NAPT_DDR_BLOCK_BYTES / sizeof(uint32_t)];
	const size_t block_words = sizeof(block) / sizeof(block[0]);
	void *mapping;
	int memory, output, result = -1;
	long page_size = sysconf(_SC_PAGESIZE);

	if (page_size <= 0 || NAPT_DDR_BASE % (unsigned long)page_size) {
		fputs("Invalid NAPT DDR mapping alignment\n", stderr);
		return -1;
	}
	memory = open("/dev/mem", O_RDONLY | O_SYNC | O_CLOEXEC);
	if (memory < 0) {
		perror("/dev/mem");
		return -1;
	}
	mapping = mmap(NULL, NAPT_DDR_SIZE, PROT_READ, MAP_SHARED, memory, (off_t)NAPT_DDR_BASE);
	close(memory);
	if (mapping == MAP_FAILED) {
		perror("mmap NAPT IPv4 DDR");
		return -1;
	}

	output = openat(dir, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (output < 0) {
		perror(name);
		goto unmap;
	}

	words = mapping;
	for (size_t base = 0; base < NAPT_DDR_SIZE / sizeof(block[0]); base += block_words) {
		for (size_t i = 0; i < block_words; i++)
			block[i] = words[base + i];
		if (write_all(output, block, sizeof(block)) < 0) {
			perror("write NAPT snapshot");
			goto incomplete;
		}
	}
	if (close(output) < 0) {
		perror("close NAPT snapshot");
		unlinkat(dir, name, 0);
		goto unmap;
	}
	printf("NAPT_DDR_SNAPSHOT /tmp/%s 0x%08" PRIx32 " 0x%08" PRIx32 " %" PRIu32 "\n",
	       name, NAPT_DDR_BASE, NAPT_DDR_END, NAPT_DDR_SIZE);
	result = fflush(stdout);
	goto unmap;

incomplete:
	close(output);
	unlinkat(dir, name, 0);
unmap:
	munmap(mapping, NAPT_DDR_SIZE);
	return result;
}

static void *map_snapshot(int dir, const char *name)
{
	struct stat info;
	void *mapping;
	int fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);

	if (fd < 0) {
		perror(name);
		return MAP_FAILED;
	}
	if (fstat(fd, &info) < 0) {
		perror(name);
		close(fd);
		return MAP_FAILED;
	}
	if (!S_ISREG(info.st_mode) || info.st_size != NAPT_DDR_SIZE) {
		fprintf(stderr, "Invalid NAPT DDR snapshot size or type: %s\n", name);
		close(fd);
		return MAP_FAILED;
	}
	mapping = mmap(NULL, NAPT_DDR_SIZE, PROT_READ, MAP_PRIVATE, fd, 0);
	close(fd);
	if (mapping == MAP_FAILED)
		perror(name);
	return mapping;
}

static void print_row(const unsigned char row[NAPT_DDR_ROW_BYTES])
{
	for (size_t i = 0; i < NAPT_DDR_ROW_BYTES; i++)
		printf("%02x", (unsigned int)row[i]);
}

static int compare_snapshots(int dir, const char *left_name, const char *right_name, unsigned int limit)
{
	const unsigned char *left = map_snapshot(dir, left_name);
	const unsigned char *right;
	unsigned int changed = 0;
	int result;

	if (left == MAP_FAILED)
		return -1;
	right = map_snapshot(dir, right_name);
	if (right == MAP_FAILED) {
		munmap((void *)left, NAPT_DDR_SIZE);
		return -1;
	}

	for (uint32_t offset = 0; offset < NAPT_DDR_SIZE; offset += NAPT_DDR_ROW_BYTES) {
		const int header = offset < NAPT_DDR_HEAD_BYTES;
		const uint32_t logical = header ? offset : offset - NAPT_DDR_HEAD_BYTES;

		if (!memcmp(left + offset, right + offset, NAPT_DDR_ROW_BYTES))
			continue;
		if (++changed > limit)
			continue;
		printf("NAPT_DDR_ROW %s %" PRIu32 " 0x%08" PRIx32 " ",
		       header ? "header" : "data", logical / NAPT_DDR_BLOCK_BYTES,
		       NAPT_DDR_BASE + offset);
		print_row(left + offset);
		putchar(' ');
		print_row(right + offset);
		putchar('\n');
	}
	printf("NAPT_DDR_DIFF changed_rows=%u shown_rows=%u truncated=%u\n",
	       changed, changed < limit ? changed : limit, changed > limit);
	result = fflush(stdout);
	munmap((void *)right, NAPT_DDR_SIZE);
	munmap((void *)left, NAPT_DDR_SIZE);
	return result;
}

static unsigned int row_limit(const char *number)
{
	unsigned long value;
	char *end;

	if (!*number || strspn(number, "0123456789") != strlen(number))
		return 0;
	errno = 0;
	value = strtoul(number, &end, 10);
	return errno || *end || value > NAPT_DDR_MAX_ROWS ? 0 : (unsigned int)value;
}

int main(int argc, char **argv)
{
	char left[NAPT_DDR_NAME_BYTES], right[NAPT_DDR_NAME_BYTES];
	unsigned int limit = NAPT_DDR_MAX_ROWS;
	int dir, result;
	const int take = argc == 3 && !strcmp(argv[1], "take");
	const int diff = (argc == 4 || argc == 5) && !strcmp(argv[1], "diff");

	if ((!take && !diff) || (argc == 5 && !(limit = row_limit(argv[4])))) {
		fprintf(stderr, "usage: %s take LABEL | diff LEFT RIGHT [1-%u]\n",
			argv[0], NAPT_DDR_MAX_ROWS);
		return EXIT_FAILURE;
	}
	if (snapshot_name(left, argv[2]) || (diff && snapshot_name(right, argv[3])))
		return EXIT_FAILURE;
	dir = open_tmp();
	if (dir < 0)
		return EXIT_FAILURE;
	result = take ? save_snapshot(dir, left) : compare_snapshots(dir, left, right, limit);
	close(dir);
	return result ? EXIT_FAILURE : EXIT_SUCCESS;
}
