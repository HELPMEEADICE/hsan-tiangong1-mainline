// SPDX-License-Identifier: GPL-2.0-only
#include <errno.h>
#include <inttypes.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum {
	STOCK_QUEUE_EMPTY_COMMAND = 0x8f1f,
	STOCK_REQUEST_SIZE = 776,
	STOCK_PEER_MAC_OFFSET = 4,
	STOCK_QUEUE_STATE_OFFSET = 12,
	MAC_SIZE = 6,
};

_Static_assert(SIOCDEVPRIVATE == 0x89f0, "Unexpected private ioctl number");
_Static_assert(offsetof(struct ifreq, ifr_data) == 16, "Unexpected ifreq ABI");

static int hex_digit(unsigned char ch)
{
	if (ch >= '0' && ch <= '9')
		return ch - '0';
	if (ch >= 'a' && ch <= 'f')
		return ch - 'a' + 10;
	if (ch >= 'A' && ch <= 'F')
		return ch - 'A' + 10;
	return -1;
}

static int parse_sta_mac(const char *text, uint8_t mac[MAC_SIZE])
{
	static const uint8_t zero[MAC_SIZE];
	unsigned int i;

	if (strlen(text) != 3 * MAC_SIZE - 1)
		return -1;
	for (i = 0; i < MAC_SIZE; i++) {
		int high = hex_digit(text[3 * i]);
		int low = hex_digit(text[3 * i + 1]);

		if (high < 0 || low < 0 || (i && text[3 * i - 1] != ':'))
			return -1;
		mac[i] = (high << 4) | low;
	}
	if ((mac[0] & 1) || !memcmp(mac, zero, sizeof(zero)))
		return -1;
	return 0;
}

static uint64_t timespec_ns(const struct timespec *ts)
{
	return (uint64_t)ts->tv_sec * UINT64_C(1000000000) + ts->tv_nsec;
}

int main(int argc, char **argv)
{
	static const uint8_t command[] = {
		STOCK_QUEUE_EMPTY_COMMAND & 0xff,
		STOCK_QUEUE_EMPTY_COMMAND >> 8,
		0, 0,
	};
	uint8_t request[STOCK_REQUEST_SIZE] = { 0 };
	struct ifreq ifr = { 0 };
	struct timespec begin, end;
	uint8_t mac[MAC_SIZE];
	size_t ifname_len;
	unsigned int empty;
	int fd, ret, ioctl_errno;

	if (argc != 3) {
		fprintf(stderr, "Usage: %s AP_INTERFACE STA_MAC\n", argv[0]);
		return 2;
	}
	ifname_len = strlen(argv[1]);
	if (!ifname_len || ifname_len >= sizeof(ifr.ifr_name) || parse_sta_mac(argv[2], mac)) {
		fputs("Specify an AP interface and a nonzero unicast STA MAC address.\n", stderr);
		return 2;
	}

	memcpy(request, command, sizeof(command));
	memcpy(request + STOCK_PEER_MAC_OFFSET, mac, sizeof(mac));
	memcpy(ifr.ifr_name, argv[1], ifname_len + 1);
	ifr.ifr_data = (char *)request;
	fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0) {
		perror("AF_INET socket");
		return EXIT_FAILURE;
	}
	if (clock_gettime(CLOCK_MONOTONIC, &begin)) {
		perror("clock_gettime before ioctl");
		close(fd);
		return EXIT_FAILURE;
	}

	ret = ioctl(fd, SIOCDEVPRIVATE, &ifr);
	ioctl_errno = errno;
	if (ret || clock_gettime(CLOCK_MONOTONIC, &end)) {
		if (ret < 0) {
			errno = ioctl_errno;
			perror("Stock WCPU TX queue ioctl");
		} else if (ret > 0) {
			fprintf(stderr, "Stock WCPU TX queue ioctl returned status %d\n", ret);
		} else {
			perror("clock_gettime after ioctl");
		}
		close(fd);
		return EXIT_FAILURE;
	}
	close(fd);

	empty = request[STOCK_QUEUE_STATE_OFFSET];
	if (memcmp(request, command, sizeof(command)) ||
	    memcmp(request + STOCK_PEER_MAC_OFFSET, mac, sizeof(mac)) || empty > 1) {
		fputs("Invalid stock WCPU TX queue response.\n", stderr);
		return EXIT_FAILURE;
	}
	printf("WCPU_TX_QUEUE iface=%s sta=%s empty=%u begin_ns=%" PRIu64
	       " end_ns=%" PRIu64 " freshness=unverified\n",
	       argv[1], argv[2], empty, timespec_ns(&begin), timespec_ns(&end));
	return EXIT_SUCCESS;
}
