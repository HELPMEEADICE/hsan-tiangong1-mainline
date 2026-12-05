// SPDX-License-Identifier: GPL-2.0-only
#include <linux/watchdog.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>

#define TIMEOUT_SECONDS 42
#define WATCHDOG_FD 9

static int measure_countdown(void)
{
	const struct timespec interval = { .tv_nsec = 20000000 };
	int previous = -1, changes = 0;
	struct timespec start, now;

	if (ioctl(WATCHDOG_FD, WDIOC_KEEPALIVE, NULL) < 0 ||
	    clock_gettime(CLOCK_MONOTONIC_RAW, &start) < 0)
		return 1;
	do {
		int left;

		if (ioctl(WATCHDOG_FD, WDIOC_GETTIMELEFT, &left) < 0 ||
		    clock_gettime(CLOCK_MONOTONIC_RAW, &now) < 0) {
			perror("watchdog countdown");
			return 1;
		}
		if (left != previous) {
			double elapsed = now.tv_sec - start.tv_sec +
					 (now.tv_nsec - start.tv_nsec) / 1e9;

			printf("watchdog_edge=%d monotonic_elapsed=%.3f\n", left, elapsed);
			fflush(stdout);
			previous = left;
			changes++;
		}
		nanosleep(&interval, NULL);
	} while (changes < 20 && now.tv_sec - start.tv_sec < 25);
	return changes != 20;
}

int main(int argc, char **argv)
{
	struct watchdog_info info = { 0 };
	int calibrate = argc == 2 && !strcmp(argv[1], "--calibrate");
	int timeout, left;

	if (argc > 2 || (argc == 2 && !calibrate && strcmp(argv[1], "--arm")))
		return 2;
	if (ioctl(WATCHDOG_FD, WDIOC_GETSUPPORT, &info) < 0) {
		perror("WDIOC_GETSUPPORT");
		return 1;
	}
	info.identity[sizeof(info.identity) - 1] = '\0';
	printf("watchdog_identity=%.*s\n", (int)sizeof(info.identity), info.identity);
	if (!strstr((const char *)info.identity, "DesignWare"))
		return 1;
	if (argc == 2) {
		timeout = TIMEOUT_SECONDS;
		if (ioctl(WATCHDOG_FD, WDIOC_SETTIMEOUT, &timeout) < 0) {
			perror("WDIOC_SETTIMEOUT");
			return 1;
		}
	}
	if (ioctl(WATCHDOG_FD, WDIOC_GETTIMEOUT, &timeout) < 0 ||
	    ioctl(WATCHDOG_FD, WDIOC_GETTIMELEFT, &left) < 0) {
		perror("watchdog timeout/timeleft");
		return 1;
	}
	printf("watchdog_timeout=%d watchdog_timeleft=%d\n", timeout, left);
	if (calibrate)
		return measure_countdown();
	return timeout != TIMEOUT_SECONDS || left < 1 || left > TIMEOUT_SECONDS;
}
