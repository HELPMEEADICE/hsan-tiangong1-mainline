// SPDX-License-Identifier: GPL-2.0-only
#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int hex_digit(char digit)
{
	if (digit >= '0' && digit <= '9')
		return digit - '0';
	if (digit >= 'a' && digit <= 'f')
		return digit - 'a' + 10;
	return -1;
}

int main(int argc, char **argv)
{
	unsigned char frame[70];
	int bypass = 1;
	struct sockaddr_ll addr = {
		.sll_family = AF_PACKET,
		.sll_protocol = htons(ETH_P_IP),
	};

	if (argc != 2 || strlen(argv[1]) != 2 * sizeof(frame))
		return EXIT_FAILURE;
	addr.sll_ifindex = if_nametoindex("eth0");
	if (!addr.sll_ifindex)
		return EXIT_FAILURE;
	for (size_t i = 0; i < sizeof(frame); i++) {
		int high = hex_digit(argv[1][2 * i]);
		int low = hex_digit(argv[1][2 * i + 1]);

		if (high < 0 || low < 0)
			return EXIT_FAILURE;
		frame[i] = (high << 4) | low;
	}
	int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_IP));
	if (fd < 0) {
		perror("AF_PACKET socket");
		return EXIT_FAILURE;
	}
	/* The GEMAC3 PHY retains its real, carrier-down state during MAC loopback. */
	if (setsockopt(fd, SOL_PACKET, PACKET_QDISC_BYPASS, &bypass, sizeof(bypass)) < 0 ||
	    sendto(fd, frame, sizeof(frame), 0, (struct sockaddr *)&addr, sizeof(addr)) != sizeof(frame)) {
		perror("GEMAC3 loopback control transmit");
		close(fd);
		return EXIT_FAILURE;
	}
	close(fd);
	return EXIT_SUCCESS;
}
