// SPDX-License-Identifier: GPL-2.0-only
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static long long monotonic_ms(void)
{
	struct timespec now;

	if (clock_gettime(CLOCK_MONOTONIC, &now) < 0) {
		perror("clock_gettime");
		exit(EXIT_FAILURE);
	}
	return now.tv_sec * 1000LL + now.tv_nsec / 1000000L;
}

int main(int argc, char **argv)
{
	static const char marker[] = "HSAN6J1!";
	struct sockaddr_ll addr = { .sll_family = AF_PACKET };
	unsigned char frame[2048];
	struct pollfd listener;
	long long deadline;
	int result = EXIT_SUCCESS;
	int fd;

	if (argc != 3 || strlen(argv[2]) != 16)
		return EXIT_FAILURE;
	addr.sll_protocol = htons(ETHERTYPE_IP);
	addr.sll_ifindex = if_nametoindex(argv[1]);
	if (!addr.sll_ifindex)
		return EXIT_FAILURE;
	fd = socket(AF_PACKET, SOCK_RAW, addr.sll_protocol);
	if (fd < 0) {
		perror("AF_PACKET socket");
		return EXIT_FAILURE;
	}
	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		perror("AF_PACKET bind");
		close(fd);
		return EXIT_FAILURE;
	}
	listener = (struct pollfd){ .fd = fd, .events = POLLIN };
	puts("NAPT_CAPTURE_READY");
	fflush(stdout);
	deadline = monotonic_ms() + 5000;
	for (;;) {
		struct sockaddr_ll received;
		socklen_t addr_len = sizeof(received);
		long long remaining = deadline - monotonic_ms();
		struct timespec stamp;
		ssize_t length;
		int ready;

		if (remaining <= 0)
			break;
		ready = poll(&listener, 1, (int)remaining);
		if (ready == 0)
			break;
		if (ready < 0 && errno == EINTR)
			continue;
		if (ready < 0 || !(listener.revents & POLLIN)) {
			result = EXIT_FAILURE;
			break;
		}
		length = recvfrom(fd, frame, sizeof(frame), 0,
				  (struct sockaddr *)&received, &addr_len);
		if (length < 0) {
			perror("AF_PACKET receive");
			result = EXIT_FAILURE;
			break;
		}
		if (length < 70 || received.sll_pkttype == PACKET_OUTGOING ||
		    memcmp(frame + 42, marker, sizeof(marker) - 1) ||
		    memcmp(frame + 50, argv[2], 16))
			continue;
		if (clock_gettime(CLOCK_REALTIME, &stamp) < 0) {
			perror("clock_gettime");
			result = EXIT_FAILURE;
			break;
		}
		printf("FRAME cpu %lld.%06ld ", (long long)stamp.tv_sec,
		       stamp.tv_nsec / 1000L);
		for (ssize_t i = 0; i < length; i++)
			printf("%02x", frame[i]);
		putchar('\n');
	}
	close(fd);
	if (result == EXIT_SUCCESS)
		puts("NAPT_CAPTURE_DONE");
	return result;
}
