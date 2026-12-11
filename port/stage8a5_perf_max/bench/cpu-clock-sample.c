/* Bounded Cortex-A9 software-clock profile. Run as root: CPU MILLISECONDS. */
#include <stdint.h>

enum {
	PAGE_BYTES = 4096,
	RING_BYTES = 16 * PAGE_BYTES,
	MAX_SAMPLES = 2048,
	PERIOD_NS = 2004008,
	MIN_WINDOW_MS = 500,
	MAX_WINDOW_MS = 3000,
	MS_PER_SECOND = 1000,
	US_PER_MS = 1000,
	NS_PER_MS = 1000000,
	NS_PER_SECOND = 1000000000,
	PERF_TYPE_SOFTWARE = 1,
	PERF_COUNT_SW_CPU_CLOCK = 0,
	PERF_SAMPLE_IP_TIME = (1 << 0) | (1 << 2),
	PERF_FORMAT_ENABLED_RUNNING_LOST = (1 << 0) | (1 << 1) | (1 << 4),
	PERF_ATTR_DISABLED = 1 << 0,
	PERF_ATTR_EXCLUDE_USER = 1 << 4,
	PERF_FLAG_CLOEXEC = 1 << 3,
	PERF_EVENT_IOC_ENABLE = 0x2400,
	PERF_EVENT_IOC_DISABLE = 0x2401,
	PERF_RECORD_LOST = 2,
	PERF_RECORD_THROTTLE = 5,
	PERF_RECORD_UNTHROTTLE = 6,
	PERF_RECORD_SAMPLE = 9,
	PERF_RECORD_LOST_SAMPLES = 13,
	PERF_RECORD_CPUMODE_MASK = 7,
	PERF_RECORD_KERNEL = 1,
	PERF_MMAP_CONTROL_OFFSET = 1024,
	PROT_READ_WRITE = 3,
	MAP_SHARED = 1,
	ITIMER_REAL = 0,
	CLOCK_MONOTONIC = 1,
	NR_READ = 3,
	NR_WRITE = 4,
	NR_IOCTL = 54,
	NR_SETITIMER = 104,
	NR_NANOSLEEP = 162,
	NR_MMAP2 = 192,
	NR_PERF_EVENT_OPEN = 364,
	NR_CLOCK_GETTIME64 = 403,
};

/* The 64-byte VER0 perf_event_attr ABI. */
struct event_attr {
	uint32_t type, size;
	uint64_t config, sample_period, sample_type, read_format, flags;
	uint32_t wakeup_events, bp_type;
	uint64_t config1;
};

struct event_values {
	uint64_t clock_ns, enabled_ns, running_ns, lost;
};

struct ring_control {
	uint64_t head, tail, offset, size;
};

struct record_header {
	uint32_t type;
	uint16_t misc, size;
};

struct sample {
	uint64_t ip, time;
};

struct summary {
	unsigned int samples, throttle_records, other_records;
	uint64_t lost_records, lost_sample_records;
};

_Static_assert(sizeof(long) == 4, "ARM EABI syscall arguments");
_Static_assert(sizeof(struct event_attr) == 64, "perf_event_attr VER0");
_Static_assert(sizeof(struct record_header) == 8, "perf record header");

static long call(long number, long first, long second, long third, long fourth,
		 long fifth, long sixth)
{
	register long r0 __asm__("r0") = first;
	register long r1 __asm__("r1") = second;
	register long r2 __asm__("r2") = third;
	register long r3 __asm__("r3") = fourth;
	register long r4 __asm__("r4") = fifth;
	register long r5 __asm__("r5") = sixth;
	register long r7 __asm__("r7") = number;

	__asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r3),
			 "r"(r4), "r"(r5), "r"(r7) : "memory", "cc");
	return r0;
}

static char *append_text(char *output, const char *text)
{
	while (*text)
		*output++ = *text++;
	return output;
}

static char *append_hex(char *output, uint64_t value, unsigned int digits)
{
	static const char hex[] = "0123456789abcdef";

	*output++ = '0';
	*output++ = 'x';
	while (digits--)
		*output++ = hex[(value >> (digits * 4)) & 0xf];
	return output;
}

static char *append_field(char *output, const char *key, uint64_t value)
{
	*output++ = ' ';
	output = append_text(output, key);
	*output++ = '=';
	return append_hex(output, value, 16);
}

static int decimal(const char *text, unsigned int limit)
{
	unsigned int value = 0;

	if (!*text)
		return -1;
	for (; *text; text++) {
		if (*text < '0' || *text > '9')
			return -1;
		value = 10 * value + (*text - '0');
		if (value > limit)
			return -1;
	}
	return value;
}

/* A fresh writable ring keeps tail at zero. It never wraps during this profile. */
static int parse_records(const uint8_t *data, unsigned int bytes,
			 struct summary *summary, char **rows)
{
	uint64_t first_time = 0, last_time = 0;
	unsigned int pos = 0;

	while (pos < bytes) {
		const struct record_header *record = (const void *)(data + pos);
		const uint64_t *body;

		if (bytes - pos < sizeof(*record) || record->size < sizeof(*record) ||
		    record->size > bytes - pos || (record->size & 7))
			return -1;
		body = (const void *)(data + pos + sizeof(*record));
		switch (record->type) {
		case PERF_RECORD_SAMPLE: {
			const struct sample *sample = (const void *)body;
			char *next = *rows;

			if (record->size != sizeof(*record) + sizeof(*sample) ||
			    (record->misc & PERF_RECORD_CPUMODE_MASK) != PERF_RECORD_KERNEL ||
			    !sample->ip || sample->ip > UINT32_MAX ||
			    sample->time < last_time || summary->samples == MAX_SAMPLES)
				return -1;
			if (!summary->samples)
				first_time = sample->time;
			last_time = sample->time;
			if (last_time - first_time > UINT32_MAX)
				return -1;
			next = append_hex(next, last_time - first_time, 8);
			*next++ = '\t';
			next = append_hex(next, sample->ip, 8);
			*next++ = '\n';
			*rows = next;
			summary->samples++;
			break;
		}
		case PERF_RECORD_LOST:
			if (record->size != 24)
				return -1;
			summary->lost_records += body[1];
			break;
		case PERF_RECORD_LOST_SAMPLES:
			if (record->size != 16)
				return -1;
			summary->lost_sample_records += body[0];
			break;
		case PERF_RECORD_THROTTLE:
		case PERF_RECORD_UNTHROTTLE:
			if (record->size != 32)
				return -1;
			summary->throttle_records++;
			break;
		default:
			summary->other_records++;
			break;
		}
		pos += record->size;
	}
	return 0;
}

static int write_all(const char *bytes, unsigned int length)
{
	while (length) {
		long written = call(NR_WRITE, 1, (long)bytes, length, 0, 0, 0);

		if (written == -4) /* EINTR */
			continue;
		if (written <= 0 || (unsigned long)written > length)
			return -1;
		bytes += written;
		length -= written;
	}
	return 0;
}

__attribute__((used))
static int entry(const uintptr_t *stack)
{
	const char *const *argv = (const void *)(stack + 1);
	static const struct event_attr attr = {
		.type = PERF_TYPE_SOFTWARE,
		.size = sizeof(attr),
		.config = PERF_COUNT_SW_CPU_CLOCK,
		.sample_period = PERIOD_NS,
		.sample_type = PERF_SAMPLE_IP_TIME,
		.read_format = PERF_FORMAT_ENABLED_RUNNING_LOST,
		.flags = PERF_ATTR_DISABLED | PERF_ATTR_EXCLUDE_USER,
	};
	static const int32_t stop_watchdog[] = {0, 0, 0, 0};
	static struct summary summary;
	static char rows[MAX_SAMPLES * 22];
	const volatile struct ring_control *control;
	struct event_values counters;
	int32_t window[2], watchdog[4];
	int64_t before[2], after[2], elapsed_ns, window_ns;
	uint64_t head;
	int cpu, milliseconds;
	long fd, mapping, slept;
	char header[450], *next, *end = rows;

	if (stack[0] != 3)
		return 64;
	cpu = decimal(argv[1], 1);
	milliseconds = decimal(argv[2], MAX_WINDOW_MS);
	if (cpu < 0 || milliseconds < MIN_WINDOW_MS)
		return 64;
	window[0] = milliseconds / MS_PER_SECOND;
	window[1] = (milliseconds % MS_PER_SECOND) * NS_PER_MS;
	window_ns = (int64_t)milliseconds * NS_PER_MS;
	watchdog[0] = 0;
	watchdog[1] = 0;
	watchdog[2] = window[0] + 1;
	watchdog[3] = (milliseconds % MS_PER_SECOND) * US_PER_MS;

	fd = call(NR_PERF_EVENT_OPEN, (long)&attr, -1, cpu, -1, PERF_FLAG_CLOEXEC, 0);
	if (fd < 0)
		return 65;
	mapping = call(NR_MMAP2, 0, PAGE_BYTES + RING_BYTES, PROT_READ_WRITE,
		       MAP_SHARED, fd, 0);
	if (mapping < 0 && mapping >= -4095)
		return 66;
	control = (const void *)((uintptr_t)mapping + PERF_MMAP_CONTROL_OFFSET);
	if (control->offset != PAGE_BYTES || control->size != RING_BYTES || control->tail)
		return 66;

	/* A timeout or terminating signal closes the fd through process exit. */
	if (call(NR_SETITIMER, ITIMER_REAL, (long)watchdog, 0, 0, 0, 0) ||
	    call(NR_CLOCK_GETTIME64, CLOCK_MONOTONIC, (long)before, 0, 0, 0, 0))
		return 67;
	if (call(NR_IOCTL, fd, PERF_EVENT_IOC_ENABLE, 0, 0, 0, 0))
		return 68;
	slept = call(NR_NANOSLEEP, (long)window, 0, 0, 0, 0, 0);
	if (call(NR_IOCTL, fd, PERF_EVENT_IOC_DISABLE, 0, 0, 0, 0))
		return 69;
	if (call(NR_CLOCK_GETTIME64, CLOCK_MONOTONIC, (long)after, 0, 0, 0, 0) ||
	    call(NR_SETITIMER, ITIMER_REAL, (long)stop_watchdog, 0, 0, 0, 0) || slept)
		return 70;
	elapsed_ns = (after[0] - before[0]) * NS_PER_SECOND + after[1] - before[1];
	if (elapsed_ns < window_ns || elapsed_ns >= window_ns + NS_PER_SECOND)
		return 70;
	if (call(NR_READ, fd, (long)&counters, sizeof(counters), 0, 0, 0) != sizeof(counters))
		return 71;

	/* DISABLE stopped the producer. Order the head read before ring data. */
	head = control->head;
	__asm__ volatile("dmb ish" : : : "memory");
	if (control->tail || head > RING_BYTES ||
	    parse_records((const void *)((uintptr_t)mapping + PAGE_BYTES), head,
			  &summary, &end))
		return 72;

	next = append_text(header, "# cpu_clock_sample_v1 cpu=");
	*next++ = '0' + cpu;
	next = append_field(next, "period_ns", PERIOD_NS);
	next = append_field(next, "elapsed_ns", elapsed_ns);
	next = append_field(next, "enabled_ns", counters.enabled_ns);
	next = append_field(next, "running_ns", counters.running_ns);
	next = append_field(next, "clock_ns", counters.clock_ns);
	next = append_field(next, "samples", summary.samples);
	next = append_field(next, "lost", counters.lost);
	next = append_field(next, "lost_records", summary.lost_records);
	next = append_field(next, "lost_sample_records", summary.lost_sample_records);
	next = append_field(next, "throttle_records", summary.throttle_records);
	next = append_field(next, "other_records", summary.other_records);
	next = append_field(next, "ring_bytes", head);
	next = append_text(next, "\ntime_offset_ns\tip\n");
	if (write_all(header, next - header) || write_all(rows, end - rows))
		return 73;
	if (summary.samples < 32 || counters.lost || summary.lost_records ||
	    summary.lost_sample_records || summary.throttle_records || summary.other_records ||
	    counters.running_ns > counters.enabled_ns ||
	    counters.enabled_ns > (uint64_t)elapsed_ns + PERIOD_NS ||
	    counters.running_ns * 10 < (uint64_t)elapsed_ns * 9 ||
	    (counters.enabled_ns - counters.running_ns) * 100 > counters.enabled_ns)
		return 74;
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
