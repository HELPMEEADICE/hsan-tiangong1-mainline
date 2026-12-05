// SPDX-License-Identifier: GPL-2.0-only
#include <fcntl.h>
#include <inttypes.h>
#include <net/if.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

struct root_ifinfo {
	char interface[32];
	uint32_t flags;
	uint32_t kind;
	uint32_t vlan;
	uint16_t link_type;
	uint16_t link_index;
	uint32_t aport;
	uint32_t group;
};

struct ipc_request {
	char name[256];
	uint32_t size;
	uint32_t result;
	struct root_ifinfo ifinfo;
};

_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "native LE32 IPC");
_Static_assert(sizeof(struct root_ifinfo) == 56, "stock root registration record");
_Static_assert(offsetof(struct root_ifinfo, link_type) == 44, "stock link encoding");
_Static_assert(offsetof(struct ipc_request, ifinfo) == 264, "stock IPC header");

int main(int argc, char **argv)
{
	static const struct root_ifinfo ports[] = {
		{ .interface = "eth1", .link_type = 1, .link_index = 1, .aport = 2 },
		{ .interface = "wlan0", .link_type = 4, .aport = 0x10000 },
	};
	struct ipc_request request = {
		.name = "hi_hi_netif_add_ifinfo_call",
		.size = sizeof(struct root_ifinfo),
	};
	const struct root_ifinfo *entry = NULL;
	int fd, ret;

	if (argc == 2) {
		for (size_t i = 0; i < sizeof(ports) / sizeof(ports[0]); i++) {
			if (!strcmp(argv[1], ports[i].interface))
				entry = &ports[i];
		}
	}
	if (!entry) {
		fprintf(stderr, "usage: %s eth1|wlan0\n", argv[0]);
		return EXIT_FAILURE;
	}
	if (!if_nametoindex(entry->interface)) {
		perror(entry->interface);
		return EXIT_FAILURE;
	}
	request.ifinfo = *entry;
	fd = open("/dev/hi_ipc", O_RDWR | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0) {
		perror("/dev/hi_ipc");
		return EXIT_FAILURE;
	}
	ret = ioctl(fd, 0, &request);
	if (ret == -1)
		perror("stock root ifinfo ioctl");
	close(fd);
	printf("STOCK_IFINFO_ADD %s transport=0x%08x result=0x%08" PRIx32
	       " link=%u/%u aport=0x%08" PRIx32 "\n",
	       entry->interface, (unsigned int)ret, request.result,
	       (unsigned int)entry->link_type, (unsigned int)entry->link_index, entry->aport);
	return ret || request.result ? EXIT_FAILURE : EXIT_SUCCESS;
}
