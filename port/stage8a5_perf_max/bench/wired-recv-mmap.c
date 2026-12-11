/* Static ARM EABI receiver for the RAM-only GEMAC2 integrity fixture. */
#include <stdint.h>

enum {
	IPV4 = 2,
	TCP_STREAM = 1,
	MIB = 1024 * 1024,
	TMPFS_MAGIC = 0x01021994,
	/* ARM O_DIRECTORY/O_NOFOLLOW differ from the asm-generic values. */
	OPEN_DIR = 040000,
	NO_FOLLOW = 0100000,
	CREATE_EXCLUSIVE_RW = 0302,
	MAP_SHARED = 1,
	PROT_READ_WRITE = 3,
	MADV_POPULATE_WRITE = 23,
	CLOCK_MONOTONIC = 1,
	EINTR = 4,
	AT_FDCWD = -100,
	NR_WRITE = 4,
	NR_FSTATFS = 100,
	NR_SETITIMER = 104,
	NR_MMAP2 = 192,
	NR_MADVISE = 220,
	NR_SCHED_SETAFFINITY = 241,
	NR_SOCKET = 281,
	NR_BIND = 282,
	NR_CONNECT = 283,
	NR_RECV = 291,
	NR_OPENAT = 322,
	NR_UNLINKAT = 328,
	NR_FALLOCATE = 352,
	NR_CLOCK_GETTIME64 = 403,
};

struct ipv4_address {
	uint16_t family;
	uint8_t port[2];
	uint8_t ip[4];
	uint8_t padding[8];
};

struct kernel_timespec {
	int64_t seconds;
	int64_t nanoseconds;
};

_Static_assert(sizeof(struct ipv4_address) == 16, "ARM IPv4 socket address");
_Static_assert(sizeof(struct kernel_timespec) == 16, "Linux clock_gettime64 ABI");

static long call(long number, long first, long second, long third, long fourth,
		 long fifth, long sixth)
{
	register long r0 __asm__("r0") = first;
	register long r1 __asm__("r1") = second;
	register long r2 __asm__("r2") = third;
	register long r3 __asm__("r3") = fourth;
	register long r4 __asm__("r4") = fifth;
	register long r5 __asm__("r5") = sixth;
	register long r7 __asm__("r7") = number;

	__asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r3),
			 "r"(r4), "r"(r5), "r"(r7) : "memory", "cc");
	return r0;
}

static unsigned int decimal(const char *text, unsigned int limit)
{
	unsigned int value = 0;
	for (; *text >= '0' && *text <= '9'; text++) {
		unsigned int digit = *text - '0';

		if (value > (limit - digit) / 10)
			return 0;
		value = value * 10 + digit;
	}
	return *text ? 0 : value;
}

static int valid_ram_directory(const char *directory)
{
	static const char prefix[] = "/tmp/s8a5-integrity-";
	for (unsigned int i = 0; i < sizeof(prefix) - 1; i++) {
		if (*directory++ != prefix[i])
			return 0;
	}
	for (unsigned int i = 0; i < 16; i++, directory++) {
		if (!((*directory >= '0' && *directory <= '9') ||
		      (*directory >= 'a' && *directory <= 'f')))
			return 0;
	}
	return !*directory;
}

static long receive(long socket, void *buffer, unsigned int length)
{
	long count;
	do {
		count = call(NR_RECV, socket, (long)buffer, length, 0, 0, 0);
	} while (count == -EINTR);
	return count;
}

static int report(unsigned int length, const struct kernel_timespec *start,
		  const struct kernel_timespec *end)
{
	static const char marker[] = "WIRED_RECV_MMAP";
	const unsigned int values[] = { length, start->seconds, start->nanoseconds,
					end->seconds, end->nanoseconds };
	char line[sizeof(marker) + 5 * 11];
	char *out = line;

	for (unsigned int i = 0; i < sizeof(marker) - 1; i++)
		*out++ = marker[i];
	for (unsigned int i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
		char digits[10];
		unsigned int value = values[i], n = 0;

		do {
			digits[n++] = '0' + value % 10;
			value /= 10;
		} while (value);
		*out++ = ' ';
		while (n)
			*out++ = digits[--n];
	}
	*out++ = '\n';
	return call(NR_WRITE, 1, (long)line, out - line, 0, 0, 0) == out - line ? 0 : 74;
}

__attribute__((used))
static int entry(const uintptr_t *stack)
{
	const char *const *argv = (const char *const *)(stack + 1);
	static const struct ipv4_address local = { .family = IPV4, .ip = {192, 168, 6, 253} };
	static struct ipv4_address peer = { .family = IPV4, .ip = {192, 168, 6, 161} };
	static const int32_t timer[] = {0, 0, 20, 0};
	static const char payload[] = "payload";
	struct kernel_timespec start, end;
	unsigned int length, port, done = 0, fs[32];
	long dir, file, mapping, socket, count;
	int status;
	char extra;

	if (stack[0] != 5)
		return 64;
	port = decimal(argv[1], 65535);
	length = decimal(argv[2], 64 * MIB);
	if (port < 1024 || (length != 16 * MIB && length != 64 * MIB) ||
	    !valid_ram_directory(argv[3]) || !argv[4][0] || argv[4][1])
		return 64;
	peer.port[0] = port >> 8;
	peer.port[1] = port;
	if (argv[4][0] == '0' || argv[4][0] == '1') {
		unsigned long mask = 1U << (argv[4][0] - '0');

		if (call(NR_SCHED_SETAFFINITY, 0, sizeof(mask), (long)&mask, 0, 0, 0))
			return 65;
	} else if (argv[4][0] != '-') {
		return 64;
	}
	if (call(NR_SETITIMER, 0, (long)timer, 0, 0, 0, 0))
		return 65;
	dir = call(NR_OPENAT, AT_FDCWD, (long)argv[3], OPEN_DIR | NO_FOLLOW, 0, 0, 0);
	if (dir < 0 || call(NR_FSTATFS, dir, (long)fs, 0, 0, 0, 0) || fs[0] != TMPFS_MAGIC)
		return 66;
	file = call(NR_OPENAT, dir, (long)payload, CREATE_EXCLUSIVE_RW | NO_FOLLOW, 0600, 0, 0);
	if (file < 0)
		return 67;
	status = 68;
	if (call(NR_FALLOCATE, file, 0, 0, 0, length, 0))
		goto failed;
	/* mmap2 addresses in the high user range can have the sign bit set. */
	mapping = call(NR_MMAP2, 0, length, PROT_READ_WRITE, MAP_SHARED, file, 0);
	if ((unsigned long)mapping >= (unsigned long)-4095 ||
	    call(NR_MADVISE, mapping, length, MADV_POPULATE_WRITE, 0, 0, 0))
		goto failed;
	status = 69;
	socket = call(NR_SOCKET, IPV4, TCP_STREAM, 0, 0, 0, 0);
	if (socket < 0 || call(NR_BIND, socket, (long)&local, sizeof(local), 0, 0, 0) ||
	    call(NR_CLOCK_GETTIME64, CLOCK_MONOTONIC, (long)&start, 0, 0, 0, 0) ||
	    call(NR_CONNECT, socket, (long)&peer, sizeof(peer), 0, 0, 0))
		goto failed;
	status = 70;
	while (done < length) {
		count = receive(socket, (char *)mapping + done, length - done);
		if (count <= 0 || (unsigned long)count > length - done)
			goto failed;
		done += count;
	}
	status = 71;
	if (receive(socket, &extra, 1) != 0)
		goto failed;
	status = 72;
	if (call(NR_CLOCK_GETTIME64, CLOCK_MONOTONIC, (long)&end, 0, 0, 0, 0))
		goto failed;
	status = report(done, &start, &end);
	if (!status)
		return 0;
failed:
	call(NR_UNLINKAT, dir, (long)payload, 0, 0, 0, 0);
	return status;
}

__attribute__((naked, noreturn))
void _start(void)
{
	__asm__ volatile("mov r0, sp\n"
			 "bl entry\n"
			 "mov r7, #1\n"
			 "svc #0");
}
