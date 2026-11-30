/* SPDX-License-Identifier: GPL-2.0-only */
/* Send one test file from the isolated WLAN address at a bounded rate. */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int send_all(int client, const char *data, size_t length)
{
	while (length) {
		ssize_t sent = send(client, data, length, MSG_NOSIGNAL);

		if (sent < 0 && errno == EINTR)
			continue;
		if (sent <= 0)
			return -1;
		data += sent;
		length -= sent;
	}
	return 0;
}

int main(int argc, char **argv)
{
	struct sockaddr_in address = { .sin_family = AF_INET };
	struct timespec interval = { 0 };
	int server = -1, client = -1, status = 1, no_delay = 1;
	char buffer[1024], *end;
	unsigned long port, delay_ms = 5;
	FILE *input;
	size_t length;

	if ((argc != 4 && argc != 5) || inet_pton(AF_INET, argv[1], &address.sin_addr) != 1)
		return 2;
	port = strtoul(argv[2], &end, 10);
	if (*end || !port || port > 65535)
		return 2;
	if (argc == 5) {
		delay_ms = strtoul(argv[4], &end, 10);
		if (*end || !delay_ms || delay_ms > 50)
			return 2;
	}
	interval.tv_nsec = delay_ms * 1000000;
	address.sin_port = htons(port);
	input = fopen(argv[3], "rb");
	if (!input) {
		perror("open test file");
		return 1;
	}
	server = socket(AF_INET, SOCK_STREAM, 0);
	if (server < 0 || bind(server, (struct sockaddr *)&address, sizeof(address)) ||
	    listen(server, 1)) {
		perror("listen");
		goto out;
	}
	client = accept(server, NULL, NULL);
	if (client < 0 || setsockopt(client, IPPROTO_TCP, TCP_NODELAY, &no_delay, sizeof(no_delay))) {
		perror("accept TCP test client");
		goto out;
	}
	while ((length = fread(buffer, 1, sizeof(buffer), input))) {
		if (send_all(client, buffer, length)) {
			perror("send TCP test file");
			goto out;
		}
		nanosleep(&interval, NULL);
	}
	if (ferror(input)) {
		perror("read test file");
		goto out;
	}
	status = 0;

out:
	if (client >= 0)
		close(client);
	if (server >= 0)
		close(server);
	fclose(input);
	return status;
}
