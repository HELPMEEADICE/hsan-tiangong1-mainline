#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <net/if_arp.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define BENCH_DEVICE "wlan0"
#define BENCH_PEER "192.168.77.2"

static int hex_digit(char digit)
{
	if (digit >= '0' && digit <= '9')
		return digit - '0';
	if (digit >= 'a' && digit <= 'f')
		return digit - 'a' + 10;
	if (digit >= 'A' && digit <= 'F')
		return digit - 'A' + 10;
	return -1;
}

static bool parse_mac(const char *text, unsigned char mac[6])
{
	unsigned char nonzero = 0;

	if (strlen(text) != 17)
		return false;
	for (int i = 0; i < 6; i++) {
		int high = hex_digit(text[3 * i]);
		int low = hex_digit(text[3 * i + 1]);

		if (high < 0 || low < 0 || (i < 5 && text[3 * i + 2] != ':'))
			return false;
		mac[i] = (unsigned char)(high * 16 + low);
		nonzero |= mac[i];
	}
	return nonzero && !(mac[0] & 1);
}

static bool station_associated(const char *mac)
{
	bool associated = false;
	int output_pipe[2];
	pid_t child, waited;
	int status;
	FILE *output;

	if (pipe(output_pipe) < 0) {
		perror("pipe");
		return false;
	}
	child = fork();
	if (child < 0) {
		perror("fork");
		close(output_pipe[0]);
		close(output_pipe[1]);
		return false;
	}
	if (!child) {
		close(output_pipe[0]);
		if (dup2(output_pipe[1], STDOUT_FILENO) < 0)
			_exit(127);
		if (output_pipe[1] != STDOUT_FILENO)
			close(output_pipe[1]);
		execl("/bin/iw", "iw", "dev", BENCH_DEVICE, "station", "get", mac, (char *)0);
		_exit(127);
	}

	close(output_pipe[1]);
	output = fdopen(output_pipe[0], "r");
	if (output) {
		char line[256], flag[8];

		while (fgets(line, sizeof(line), output)) {
			if (sscanf(line, " associated: %7s", flag) == 1)
				associated = !strcmp(flag, "yes");
		}
		associated = associated && !ferror(output);
		fclose(output);
	} else {
		perror("fdopen");
		close(output_pipe[0]);
	}
	do {
		waited = waitpid(child, &status, 0);
	} while (waited < 0 && errno == EINTR);
	return associated && waited == child && WIFEXITED(status) && !WEXITSTATUS(status);
}

static int update_arp(int fd, struct arpreq *request, bool set)
{
	struct arpreq existing = *request;
	bool permanent = false;
	bool matches = false;

	if (!ioctl(fd, SIOCGARP, &existing)) {
		permanent = existing.arp_flags & ATF_PERM;
		matches = (existing.arp_flags & (ATF_PERM | ATF_COM | ATF_PUBL)) ==
			  (ATF_PERM | ATF_COM) &&
			  existing.arp_ha.sa_family == ARPHRD_ETHER &&
			  !memcmp(existing.arp_ha.sa_data, request->arp_ha.sa_data, 6);
	} else if (errno != ENXIO && errno != ENOENT) {
		perror("SIOCGARP");
		return 1;
	}
	if (permanent && !matches) {
		fprintf(stderr, BENCH_PEER " on " BENCH_DEVICE " has a different permanent ARP entry\n");
		return 1;
	}
	if (set && !matches) {
		request->arp_flags = ATF_PERM | ATF_COM;
		if (ioctl(fd, SIOCSARP, request) < 0) {
			perror("SIOCSARP");
			return 1;
		}
	}
	if (!set && matches && ioctl(fd, SIOCDARP, request) < 0) {
		perror("SIOCDARP");
		return 1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	struct sockaddr_in peer = { .sin_family = AF_INET };
	struct arpreq request = { 0 };
	unsigned char mac[6];
	bool set;
	int fd, result;

	if (argc != 3 || (strcmp(argv[1], "set") && strcmp(argv[1], "del")) ||
	    !parse_mac(argv[2], mac)) {
		fprintf(stderr, "Usage: %s {set|del} STA_MAC\n", argv[0]);
		return 2;
	}
	set = !strcmp(argv[1], "set");
	if (set && !station_associated(argv[2])) {
		fprintf(stderr, "%s is not associated on " BENCH_DEVICE "\n", argv[2]);
		return 1;
	}
	if (inet_pton(AF_INET, BENCH_PEER, &peer.sin_addr) != 1)
		return 1;
	memcpy(&request.arp_pa, &peer, sizeof(peer));
	memcpy(request.arp_dev, BENCH_DEVICE, sizeof(BENCH_DEVICE));
	request.arp_ha.sa_family = ARPHRD_ETHER;
	memcpy(request.arp_ha.sa_data, mac, sizeof(mac));

	fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0) {
		perror("socket");
		return 1;
	}
	result = update_arp(fd, &request, set);
	close(fd);
	return result;
}
