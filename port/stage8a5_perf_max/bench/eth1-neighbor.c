/* RAM-only ARM EABI neighbor helper for fixture peer 192.168.6.161. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
	AF_INET = 2,
	AF_NETLINK = 16,
	SOCK_RAW = 3,
	NLMSG_ERROR = 2,
	NLM_F_REQUEST = 0x01,
	NLM_F_ACK = 0x04,
	NLM_F_EXCL = 0x200,
	NLM_F_CREATE = 0x400,
	RTM_NEWNEIGH = 28,
	RTM_DELNEIGH = 29,
	NDA_DST = 1,
	NDA_LLADDR = 2,
	NUD_PERMANENT = 0x80,
	POLLIN = 1,
	MSG_DONTWAIT = 0x40,
	NR_POLL = 168,
	NR_SOCKET = 281,
	NR_SENDTO = 290,
	NR_RECVFROM = 292,
};

struct netlink_header {
	uint32_t length;
	uint16_t type;
	uint16_t flags;
	uint32_t sequence;
	uint32_t port;
};

struct netlink_address {
	uint16_t family;
	uint16_t pad;
	uint32_t port;
	uint32_t groups;
};

struct attribute {
	uint16_t length;
	uint16_t type;
};

struct neighbor_request {
	struct netlink_header header;
	uint8_t family;
	uint8_t pad1;
	uint16_t pad2;
	int32_t ifindex;
	uint16_t state;
	uint8_t flags;
	uint8_t type;
	struct attribute destination;
	uint8_t ipv4[4];
	struct attribute link_address;
	uint8_t mac[6];
	uint8_t alignment[2];
};

struct ack {
	struct netlink_header header;
	int32_t error;
	struct netlink_header request;
	uint8_t trailing[32];
};

struct poll_fd {
	int32_t fd;
	int16_t events;
	int16_t revents;
};

_Static_assert(sizeof(struct netlink_address) == 12, "ARM netlink sockaddr");
_Static_assert(sizeof(struct netlink_header) == 16, "ARM netlink message header");
_Static_assert(offsetof(struct neighbor_request, link_address) == 36, "neighbor deletion size");
_Static_assert(sizeof(struct neighbor_request) == 48, "neighbor addition size");

static int read_hex(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return 10 + c - 'a';
	return -1;
}

static bool set_neighbor_args(struct neighbor_request *req, const char *index, const char *mac)
{
	int32_t ifindex = 0;

	for (; *index >= '0' && *index <= '9'; index++) {
		if (ifindex > (INT32_MAX - 9) / 10)
			return false;
		ifindex = 10 * ifindex + (*index - '0');
	}
	if (*index || !ifindex)
		return false;
	req->ifindex = ifindex;

	for (unsigned int i = 0; i < sizeof(req->mac); i++) {
		int high = read_hex(*mac++);
		if (high < 0)
			return false;
		int low = read_hex(*mac++);
		if (low < 0 || *mac++ != (i == 5 ? '\0' : ':'))
			return false;
		req->mac[i] = (high << 4) | low;
	}
	return !(req->mac[0] & 1);
}

static struct neighbor_request neighbor_message(bool add)
{
	return (struct neighbor_request) {
		.header = {
			.length = add ? sizeof(struct neighbor_request) :
					offsetof(struct neighbor_request, link_address),
			.type = add ? RTM_NEWNEIGH : RTM_DELNEIGH,
			.flags = NLM_F_REQUEST | NLM_F_ACK | (add ? NLM_F_CREATE | NLM_F_EXCL : 0),
			.sequence = 1,
		},
		.family = AF_INET,
		.state = add ? NUD_PERMANENT : 0,
		.destination = { .length = sizeof(struct attribute) + 4, .type = NDA_DST },
		.ipv4 = {192, 168, 6, 161},
		.link_address = { .length = sizeof(struct attribute) + 6, .type = NDA_LLADDR },
	};
}

#ifdef __arm__
static long call(long number, long a, long b, long c, long d, long e, long f)
{
	register long r0 __asm__("r0") = a;
	register long r1 __asm__("r1") = b;
	register long r2 __asm__("r2") = c;
	register long r3 __asm__("r3") = d;
	register long r4 __asm__("r4") = e;
	register long r5 __asm__("r5") = f;
	register long r7 __asm__("r7") = number;

	__asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r3),
			 "r"(r4), "r"(r5), "r"(r7) : "memory", "cc");
	return r0;
}

__attribute__((used))
static int entry(const uintptr_t *stack)
{
	const char *const *argv = (const char *const *)(stack + 1);
	struct netlink_address kernel = { .family = AF_NETLINK };
	struct netlink_address sender;
	uint32_t sender_size = sizeof(sender);
	struct ack ack;

	if (stack[0] != 4 || (argv[1][0] != 'a' && argv[1][0] != 'd') || argv[1][1])
		return 64;

	struct neighbor_request req = neighbor_message(argv[1][0] == 'a');
	if (!set_neighbor_args(&req, argv[2], argv[3]))
		return 64;

	long fd = call(NR_SOCKET, AF_NETLINK, SOCK_RAW, 0, 0, 0, 0);
	if (fd < 0)
		return 65;
	if (call(NR_SENDTO, fd, (long)&req, req.header.length, 0,
		 (long)&kernel, sizeof(kernel)) != (long)req.header.length)
		return 66;
	struct poll_fd pending = { .fd = fd, .events = POLLIN };
	if (call(NR_POLL, (long)&pending, 1, 2000, 0, 0, 0) != 1 || !(pending.revents & POLLIN))
		return 67;
	long count = call(NR_RECVFROM, fd, (long)&ack, sizeof(ack), MSG_DONTWAIT,
			  (long)&sender, (long)&sender_size);
	if (count < 36 || sender_size != sizeof(sender) || sender.family != AF_NETLINK ||
	    sender.port || ack.header.type != NLMSG_ERROR || ack.header.sequence != 1 ||
	    ack.request.type != req.header.type || ack.request.sequence != 1)
		return 67;
	return ack.error <= 0 && ack.error > -64 ? -ack.error : 68;
}

__attribute__((naked, noreturn))
void _start(void)
{
	__asm__ volatile("mov r0, sp\n"
			 "bl entry\n"
			 "mov r7, #1\n"
			 "svc #0");
}
#endif
