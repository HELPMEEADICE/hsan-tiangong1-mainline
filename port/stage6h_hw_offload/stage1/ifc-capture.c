// SPDX-License-Identifier: GPL-2.0-only
#include <arpa/inet.h>
#include <linux/ethtool.h>
#include <linux/if_packet.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#define PROBE_ETHERTYPE 0x88b5
#define PROBE_SIZE 60
#define PROBE_COUNT 32
#define PROBE_TOKEN_SIZE 16

static int show_phy(const char *interface)
{
	struct ethtool_cmd settings = { .cmd = ETHTOOL_GSET };
	struct ifreq request = { .ifr_data = (void *)&settings };
	int sock;

	if (strlen(interface) >= sizeof(request.ifr_name))
		return EXIT_FAILURE;
	strcpy(request.ifr_name, interface);
	sock = socket(AF_INET, SOCK_DGRAM, 0);
	if (sock < 0) {
		perror("ethtool socket");
		return EXIT_FAILURE;
	}
	if (ioctl(sock, SIOCETHTOOL, &request) < 0) {
		perror("ETHTOOL_GSET");
		close(sock);
		return EXIT_FAILURE;
	}
	close(sock);
	printf("%u\n", settings.phy_address);
	return EXIT_SUCCESS;
}

int main(int argc, char **argv)
{
	static const unsigned char prefix[] = { 0x02, 0, 0, 0x06, 0x08 };
	struct sockaddr_ll bound = { .sll_family = AF_PACKET };
	unsigned char frame[128];
	uint32_t sequence, seen = 0;
	unsigned int received = 0;
	char destination;
	int sock;

	if (argc == 3 && !strcmp(argv[1], "--phy"))
		return show_phy(argv[2]);
	if (argc != 4 || strlen(argv[2]) != PROBE_TOKEN_SIZE ||
	    (strcmp(argv[3], "1") && strcmp(argv[3], "2")))
		return EXIT_FAILURE;
	destination = argv[3][0] - '0';
	bound.sll_ifindex = if_nametoindex(argv[1]);
	bound.sll_protocol = htons(PROBE_ETHERTYPE);
	if (!bound.sll_ifindex)
		return EXIT_FAILURE;
	sock = socket(AF_PACKET, SOCK_RAW, bound.sll_protocol);
	if (sock < 0 || bind(sock, (struct sockaddr *)&bound, sizeof(bound)) < 0) {
		perror("AF_PACKET bind");
		return EXIT_FAILURE;
	}
	puts("IFC_CAPTURE_READY");
	fflush(stdout);
	while (received < PROBE_COUNT) {
		struct sockaddr_ll from;
		socklen_t from_len = sizeof(from);
		ssize_t length = recvfrom(sock, frame, sizeof(frame), 0,
					  (struct sockaddr *)&from, &from_len);

		if (length < 0) {
			perror("AF_PACKET receive");
			return EXIT_FAILURE;
		}
		if (length != PROBE_SIZE || from.sll_pkttype == PACKET_OUTGOING ||
		    memcmp(frame, prefix, sizeof(prefix)) || frame[5] != destination ||
		    memcmp(frame + 14, "HSAN6H1!", 8) ||
		    memcmp(frame + 22, argv[2], PROBE_TOKEN_SIZE))
			continue;
		memcpy(&sequence, frame + 38, sizeof(sequence));
		sequence = ntohl(sequence);
		if (sequence >= PROBE_COUNT || (seen & (UINT32_C(1) << sequence))) {
			fprintf(stderr, "Unexpected sequence %u\n", sequence);
			return EXIT_FAILURE;
		}
		seen |= UINT32_C(1) << sequence;
		received++;
	}
	close(sock);
	printf("IFC_CAPTURE_OK frames=%u sequences=%08x\n", received, seen);
	return EXIT_SUCCESS;
}
