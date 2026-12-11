/* One bounded count-only Cortex-A9 PMU diagnostic for the RAM bench. */
#include <stddef.h>
#include <stdint.h>

enum {
	CPU_COUNT = 2,
	EVENT_COUNT = 3,
	WINDOW_NS = 100000000,
	WATCHDOG_US = 250000,
	NS_PER_SECOND = 1000000000,
	SIZE_VER0 = 64,
	TYPE_HARDWARE = 0,
	CPU_CYCLES = 0,
	INSTRUCTIONS = 1,
	CACHE_MISSES = 3,
	FORMAT_ENABLED_RUNNING_GROUP = (1 << 0) | (1 << 1) | (1 << 3),
	ATTR_DISABLED = 1 << 0,
	ATTR_PINNED = 1 << 2,
	FLAG_CLOEXEC = 1 << 3,
	IOCTL_ENABLE = 0x2400,
	IOCTL_DISABLE = 0x2401,
	IOCTL_FLAG_GROUP = 1,
	ITIMER_REAL = 0,
	CLOCK_MONOTONIC = 1,
	NR_READ = 3,
	NR_WRITE = 4,
	NR_IOCTL = 54,
	NR_SETITIMER = 104,
	NR_NANOSLEEP = 162,
	NR_PERF_EVENT_OPEN = 364,
	NR_CLOCK_GETTIME64 = 403,
};

/* First published little-endian Linux perf_event_attr, with no sampling. */
struct event_attr {
	uint32_t type, size;
	uint64_t config, sample_period, sample_type, read_format, flags;
	uint32_t wakeup_events, bp_type;
	uint64_t config1;
};

struct event_values {
	uint64_t count, enabled_ns, running_ns;
	uint64_t value[EVENT_COUNT];
};

_Static_assert(sizeof(struct event_attr) == SIZE_VER0, "perf_event_attr VER0");
_Static_assert(offsetof(struct event_attr, flags) == 40, "perf_event_attr flags");
_Static_assert(sizeof(struct event_values) == 48, "perf group read layout");
_Static_assert(sizeof(long) == 4, "ARM EABI syscall arguments");

static long call(long number, long first, long second, long third, long fourth,
		 long fifth)
{
	register long r0 __asm__("r0") = first;
	register long r1 __asm__("r1") = second;
	register long r2 __asm__("r2") = third;
	register long r3 __asm__("r3") = fourth;
	register long r4 __asm__("r4") = fifth;
	register long r7 __asm__("r7") = number;

	__asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r3),
			 "r"(r4), "r"(r7) : "memory", "cc");
	return r0;
}

static long open_event(unsigned int cpu, long group, uint64_t config)
{
	static struct event_attr attr = {
		.type = TYPE_HARDWARE,
		.size = SIZE_VER0,
		.read_format = FORMAT_ENABLED_RUNNING_GROUP,
	};

	attr.config = config;
	attr.flags = ATTR_DISABLED | (group < 0 ? ATTR_PINNED : 0);
	return call(NR_PERF_EVENT_OPEN, (long)&attr, -1, cpu, group, FLAG_CLOEXEC);
}

static char *append_number(char *output, uint32_t value, char delimiter)
{
	char reversed[10];
	unsigned int digits = 0;

	do {
		reversed[digits++] = '0' + value % 10;
		value /= 10;
	} while (value);
	while (digits)
		*output++ = reversed[--digits];
	*output++ = delimiter;
	return output;
}

__attribute__((used))
static int entry(const uintptr_t *stack)
{
	static const uint64_t events[] = {CPU_CYCLES, INSTRUCTIONS, CACHE_MISSES};
	static const int32_t window[] = {0, WINDOW_NS};
	static const int32_t watchdog[] = {0, 0, 0, WATCHDOG_US};
	static const char header[] =
		"cpu\tcycles\tinstructions_rename\tl1d_refill\tenabled_ns\trunning_ns\telapsed_ns\n";
	struct event_values values[CPU_COUNT];
	int64_t before[2], after[2], elapsed_ns;
	long leader[CPU_COUNT];
	unsigned int cpu, event;

	if (stack[0] != 1)
		return 64;
	for (cpu = 0; cpu < CPU_COUNT; cpu++) {
		leader[cpu] = open_event(cpu, -1, events[0]);
		if (leader[cpu] < 0)
			return 65;
		for (event = 1; event < EVENT_COUNT; event++)
			if (open_event(cpu, leader[cpu], events[event]) < 0)
				return 65;
	}

	/* Default SIGALRM and process exit release all groups on timeout or error. */
	if (call(NR_SETITIMER, ITIMER_REAL, (long)watchdog, 0, 0, 0) ||
	    call(NR_CLOCK_GETTIME64, CLOCK_MONOTONIC, (long)before, 0, 0, 0))
		return 66;
	for (cpu = 0; cpu < CPU_COUNT; cpu++)
		if (call(NR_IOCTL, leader[cpu], IOCTL_ENABLE, IOCTL_FLAG_GROUP, 0, 0))
			return 67;
	if (call(NR_NANOSLEEP, (long)window, 0, 0, 0, 0))
		return 68;
	for (cpu = 0; cpu < CPU_COUNT; cpu++)
		if (call(NR_IOCTL, leader[cpu], IOCTL_DISABLE, IOCTL_FLAG_GROUP, 0, 0))
			return 69;
	if (call(NR_CLOCK_GETTIME64, CLOCK_MONOTONIC, (long)after, 0, 0, 0))
		return 66;
	elapsed_ns = (after[0] - before[0]) * NS_PER_SECOND + after[1] - before[1];
	if (elapsed_ns < WINDOW_NS || elapsed_ns >= WATCHDOG_US * 1000)
		return 71;

	for (cpu = 0; cpu < CPU_COUNT; cpu++) {
		struct event_values *v = &values[cpu];

		if (call(NR_READ, leader[cpu], (long)v, sizeof(*v), 0, 0) != sizeof(*v))
			return 70;
		if (v->count != EVENT_COUNT || v->running_ns < WINDOW_NS * 9 / 10 ||
		    v->running_ns > v->enabled_ns || v->enabled_ns >= WATCHDOG_US * 1000 ||
		    (v->enabled_ns - v->running_ns) * 100 > v->enabled_ns)
			return 71;
		for (event = 0; event < EVENT_COUNT; event++)
			if (v->value[event] >= UINT32_MAX / 2)
				return 71;
	}

	if (call(NR_WRITE, 1, (long)header, sizeof(header) - 1, 0, 0) != sizeof(header) - 1)
		return 72;
	for (cpu = 0; cpu < CPU_COUNT; cpu++) {
		const struct event_values *v = &values[cpu];
		char line[7 * 11], *end = append_number(line, cpu, '\t');

		for (event = 0; event < EVENT_COUNT; event++)
			end = append_number(end, v->value[event], '\t');
		end = append_number(end, v->enabled_ns, '\t');
		end = append_number(end, v->running_ns, '\t');
		end = append_number(end, elapsed_ns, '\n');
		if (call(NR_WRITE, 1, (long)line, end - line, 0, 0) != end - line)
			return 72;
	}
	return 0;
}

__attribute__((naked, noreturn))
void _start(void)
{
	__asm__ volatile("mov r0, sp\n"
			 "bl entry\n"
			 "mov r7, #1\n"
			 "svc #0");
}
