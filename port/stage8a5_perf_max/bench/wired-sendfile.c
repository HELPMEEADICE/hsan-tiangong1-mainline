/* ARM EABI sender for the RAM-only GEMAC2 integrity fixture. */
#include <stdint.h>

enum {
	IPV4 = 2,
	TCP_STREAM = 1,
	SHUT_WRITE = 1,
	MIB = 1024 * 1024,
	NR_SETITIMER = 104,
	NR_SENDFILE64 = 239,
	NR_SOCKET = 281,
	NR_BIND = 282,
	NR_CONNECT = 283,
	NR_SHUTDOWN = 293,
};

struct ipv4_address {
	uint16_t family;
	uint8_t port[2];
	uint8_t ip[4];
	uint8_t padding[8];
};

_Static_assert(sizeof(struct ipv4_address) == 16, "ARM IPv4 socket address");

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

static long call(long number, long first, long second, long third, long fourth)
{
	register long r0 __asm__("r0") = first;
	register long r1 __asm__("r1") = second;
	register long r2 __asm__("r2") = third;
	register long r3 __asm__("r3") = fourth;
	register long r7 __asm__("r7") = number;

	__asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r3),
			 "r"(r7) : "memory", "cc");
	return r0;
}

__attribute__((used))
static int entry(const uintptr_t *stack)
{
	const char *const *argv = (const char *const *)(stack + 1);
	static const struct ipv4_address source = { .family = IPV4, .ip = {192, 168, 6, 253} };
	static struct ipv4_address peer = { .family = IPV4, .ip = {192, 168, 6, 161} };
	/* ARM setitimer(ITIMER_REAL) takes interval then expiry, both timevals. */
	static const int32_t timer[] = {0, 0, 20, 0};
	unsigned int port, remaining;
	long sock;

	if (stack[0] != 3)
		return 64;
	port = decimal(argv[1], 65534);
	remaining = decimal(argv[2], 64 * MIB);
	if (port < 1024 || (remaining != 16 * MIB && remaining != 64 * MIB))
		return 64;
	peer.port[0] = port >> 8;
	peer.port[1] = port;

	if (call(NR_SETITIMER, 0, (long)timer, 0, 0))
		return 65;
	sock = call(NR_SOCKET, IPV4, TCP_STREAM, 0, 0);
	if (sock < 0 || call(NR_BIND, sock, (long)&source, sizeof(source), 0))
		return 65;
	if (call(NR_CONNECT, sock, (long)&peer, sizeof(peer), 0))
		return 66;
	while (remaining) {
		long sent = call(NR_SENDFILE64, sock, 0, 0, remaining);

		if (sent == -4) /* EINTR */
			continue;
		if (sent <= 0 || (unsigned long)sent > remaining)
			return 67;
		remaining -= sent;
	}
	return call(NR_SHUTDOWN, sock, SHUT_WRITE, 0, 0) ? 68 : 0;
}

__attribute__((naked, noreturn))
void _start(void)
{
	__asm__ volatile("mov r0, sp\n"
			 "bl entry\n"
			 "mov r7, #1\n"
			 "svc #0");
}
