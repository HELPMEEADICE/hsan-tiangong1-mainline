// SPDX-License-Identifier: GPL-2.0-only
/* Minimal read-only ethtool -S client for the Stage 5 initramfs. */
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int ethtool(int fd, struct ifreq *ifr, void *data)
{
	ifr->ifr_data = data;
	return ioctl(fd, SIOCETHTOOL, ifr);
}

int main(int argc, char **argv)
{
	struct {
		uint32_t cmd;
		uint32_t reserved;
		uint64_t mask;
		uint32_t count;
	} set = { .cmd = ETHTOOL_GSSET_INFO, .mask = 1ULL << ETH_SS_STATS };
	struct ethtool_gstrings *names = NULL;
	struct ethtool_stats *stats = NULL;
	struct ifreq ifr = {};
	unsigned int i;
	int fd, ret = 1;

	if (argc != 3 || strcmp(argv[1], "-S") || strlen(argv[2]) >= IFNAMSIZ) {
		fprintf(stderr, "Usage: ethtool -S IFACE\n");
		return 2;
	}
	strcpy(ifr.ifr_name, argv[2]);
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) {
		perror("socket");
		return 1;
	}
	if (ethtool(fd, &ifr, &set) < 0) {
		perror("ETHTOOL_GSSET_INFO");
		goto out;
	}
	if (!set.mask || !set.count || set.count > 1024)
		goto out;
	names = calloc(1, sizeof(*names) + set.count * ETH_GSTRING_LEN);
	stats = calloc(1, sizeof(*stats) + set.count * sizeof(stats->data[0]));
	if (!names || !stats) {
		perror("calloc");
		goto out;
	}
	names->cmd = ETHTOOL_GSTRINGS;
	names->string_set = ETH_SS_STATS;
	names->len = set.count;
	stats->cmd = ETHTOOL_GSTATS;
	stats->n_stats = set.count;
	if (ethtool(fd, &ifr, names) < 0 || ethtool(fd, &ifr, stats) < 0) {
		perror("ethtool stats");
		goto out;
	}
	for (i = 0; i < set.count; i++)
		printf("%.*s: %llu\n", ETH_GSTRING_LEN, (char *)names->data + i * ETH_GSTRING_LEN,
		       (unsigned long long)stats->data[i]);
	ret = 0;
out:
	free(stats);
	free(names);
	close(fd);
	return ret;
}
