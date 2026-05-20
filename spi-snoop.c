// SPDX-License-Identifier: GPL-2.0
/*
 * spi-snoop.c -- userspace half of spi-snoop.
 *
 * Loads the CO-RE BPF object, attaches the tracepoints and (best-effort)
 * the spidev kprobes, then drains the ring buffer and pretty-prints each
 * SPI event with wall-clock timestamps and hex tx/rx payloads.
 */

#include <errno.h>
#include <getopt.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <bpf/libbpf.h>

#include "spi-snoop.skel.h"

#define SPI_DUMP_MAX  64
#define TASK_COMM_LEN 16
#define NSEC_PER_SEC  1000000000ULL

enum spi_event_kind {
	EVT_MSG_START = 1,
	EVT_MSG_DONE,
	EVT_XFER_TX,
	EVT_XFER_RX,
	EVT_SYSC_READ,
	EVT_SYSC_WRITE,
	EVT_SYSC_IOCTL,
};

struct spi_event {
	__u64 ts_ns;
	__u32 pid;
	__u32 kind;
	__s32 bus_num;
	__s32 chip_select;
	__u32 len;
	__u32 speed_hz;
	__u32 mode;
	__u32 bits_per_word;
	__u32 actual_length;
	__u32 ioctl_cmd;
	__u32 syscall_len;
	__u32 data_len;
	__s32 status;
	char  comm[TASK_COMM_LEN];
	__u8  data[SPI_DUMP_MAX];
};

static volatile sig_atomic_t stop;
static void on_sig(int s) { (void)s; stop = 1; }

/* Anchor for ktime -> wall-clock conversion, sampled at startup. */
static __u64 mono_at_start_ns;
static __u64 real_at_start_ns;

static __u64 ts_to_ns(const struct timespec *ts)
{
	return (__u64)ts->tv_sec * NSEC_PER_SEC + (__u64)ts->tv_nsec;
}

static void sample_clock_anchor(void)
{
	struct timespec mono, real;
	clock_gettime(CLOCK_MONOTONIC, &mono);
	clock_gettime(CLOCK_REALTIME,  &real);
	mono_at_start_ns = ts_to_ns(&mono);
	real_at_start_ns = ts_to_ns(&real);
}

static void format_wallclock(__u64 ktime_ns, char *out, size_t cap)
{
	__u64 real_ns = real_at_start_ns + (ktime_ns - mono_at_start_ns);
	time_t s    = real_ns / NSEC_PER_SEC;
	unsigned us = (real_ns % NSEC_PER_SEC) / 1000;
	struct tm tm;
	localtime_r(&s, &tm);
	size_t n = strftime(out, cap, "%H:%M:%S", &tm);
	snprintf(out + n, cap - n, ".%06u", us);
}

static void print_hex(const __u8 *p, __u32 n)
{
	for (__u32 i = 0; i < n; i++) printf("%02x", p[i]);
}

static const char *kind_label(__u32 k)
{
	switch (k) {
	case EVT_MSG_START:  return "MSG  start";
	case EVT_MSG_DONE:   return "MSG  done ";
	case EVT_XFER_TX:    return "XFER tx   ";
	case EVT_XFER_RX:    return "XFER rx   ";
	case EVT_SYSC_READ:  return "SYSC read ";
	case EVT_SYSC_WRITE: return "SYSC write";
	case EVT_SYSC_IOCTL: return "SYSC ioctl";
	default:             return "??        ";
	}
}

static int on_event(void *ctx, void *data, size_t sz)
{
	const struct spi_event *e = data;
	char ts[32];

	(void)ctx; (void)sz;

	format_wallclock(e->ts_ns, ts, sizeof(ts));

	if (e->bus_num >= 0)
		printf("%s %s  bus=%-2d cs=%-2d", ts, kind_label(e->kind),
		       e->bus_num, e->chip_select);
	else
		printf("%s %s          ", ts, kind_label(e->kind));

	switch (e->kind) {
	case EVT_MSG_START:
		printf("\n");
		break;
	case EVT_MSG_DONE:
		printf(" actual_length=%u status=%d\n",
		       e->actual_length, e->status);
		break;
	case EVT_XFER_TX:
		printf(" len=%u speed=%u mode=0x%x bits=%u tx=",
		       e->len, e->speed_hz, e->mode, e->bits_per_word);
		print_hex(e->data, e->data_len);
		if (e->data_len < e->len)
			printf("…(%u/%u)", e->data_len, e->len);
		printf("\n");
		break;
	case EVT_XFER_RX:
		printf(" len=%u rx=", e->len);
		print_hex(e->data, e->data_len);
		if (e->data_len < e->len)
			printf("…(%u/%u)", e->data_len, e->len);
		printf("\n");
		break;
	case EVT_SYSC_READ:
	case EVT_SYSC_WRITE:
		printf(" pid=%u comm=%s count=%u\n",
		       e->pid, e->comm, e->syscall_len);
		break;
	case EVT_SYSC_IOCTL: {
		__u32 cmd = e->ioctl_cmd;
		__u32 nr   = cmd        & 0xff;
		__u32 type = (cmd >> 8) & 0xff;
		__u32 size = (cmd >> 16) & 0x3fff;
		if (type == 'k' && nr == 0)
			printf(" pid=%u comm=%s SPI_IOC_MESSAGE n_xfers=%u\n",
			       e->pid, e->comm, size / 32);
		else if (type == 'k')
			printf(" pid=%u comm=%s SPI_IOC nr=%u cmd=0x%x\n",
			       e->pid, e->comm, nr, cmd);
		else
			printf(" pid=%u comm=%s cmd=0x%x\n",
			       e->pid, e->comm, cmd);
		break;
	}
	}
	fflush(stdout);
	return 0;
}

static int libbpf_print_filtered(enum libbpf_print_level lvl,
				 const char *fmt, va_list ap)
{
	if (lvl == LIBBPF_DEBUG) return 0;
	return vfprintf(stderr, fmt, ap);
}

static void usage(const char *prog)
{
	fprintf(stderr,
	    "Usage: %s [-b BUS] [-c CS] [-q] [-v]\n"
	    "  -b BUS  only show SPI bus number BUS (default: all)\n"
	    "  -c CS   only show chip-select CS    (default: all)\n"
	    "  -q      suppress spidev syscall events\n"
	    "  -v      verbose libbpf output\n"
	    "  -h      this help\n",
	    prog);
}

/* Best-effort kprobe attach: warn but don't abort if the symbol is missing
 * (e.g. spidev built as a module that isn't currently loaded). */
static void try_attach(struct bpf_program *prog, struct bpf_link **link_out,
		       const char *what)
{
	struct bpf_link *link = bpf_program__attach(prog);
	int err = libbpf_get_error(link);
	if (err) {
		fprintf(stderr,
		    "warn: %s kprobe attach failed (%d) — "
		    "spidev module loaded?  Syscall events from %s won't appear.\n",
		    what, err, what);
		*link_out = NULL;
	} else {
		*link_out = link;
	}
}

int main(int argc, char **argv)
{
	struct spi_snoop_bpf *skel = NULL;
	struct ring_buffer *rb = NULL;
	int filter_bus = -1, filter_cs = -1;
	bool include_syscalls = true;
	bool verbose = false;
	int err = 0, opt;

	while ((opt = getopt(argc, argv, "b:c:qvh")) != -1) {
		switch (opt) {
		case 'b': filter_bus = atoi(optarg); break;
		case 'c': filter_cs  = atoi(optarg); break;
		case 'q': include_syscalls = false;  break;
		case 'v': verbose = true;            break;
		case 'h': usage(argv[0]); return 0;
		default:  usage(argv[0]); return 1;
		}
	}

	libbpf_set_print(verbose ? NULL : libbpf_print_filtered);

	skel = spi_snoop_bpf__open();
	if (!skel) {
		fprintf(stderr, "failed to open skeleton\n");
		return 1;
	}

	skel->rodata->filter_bus       = filter_bus;
	skel->rodata->filter_cs        = filter_cs;
	skel->rodata->include_syscalls = include_syscalls;

	err = spi_snoop_bpf__load(skel);
	if (err) {
		fprintf(stderr, "failed to load BPF object: %d\n", err);
		goto out;
	}

	/* tp_btf programs: must attach (the spi tracepoints are mainline). */
	skel->links.on_spi_message_start =
		bpf_program__attach(skel->progs.on_spi_message_start);
	skel->links.on_spi_message_done =
		bpf_program__attach(skel->progs.on_spi_message_done);
	skel->links.on_spi_transfer_start =
		bpf_program__attach(skel->progs.on_spi_transfer_start);
	skel->links.on_spi_transfer_stop =
		bpf_program__attach(skel->progs.on_spi_transfer_stop);

	if (!skel->links.on_spi_message_start ||
	    !skel->links.on_spi_message_done  ||
	    !skel->links.on_spi_transfer_start ||
	    !skel->links.on_spi_transfer_stop) {
		fprintf(stderr,
		    "failed to attach spi tracepoints — "
		    "is CONFIG_SPI enabled?\n");
		err = -1;
		goto out;
	}

	if (include_syscalls) {
		try_attach(skel->progs.on_spidev_read,
			   &skel->links.on_spidev_read,  "spidev_read");
		try_attach(skel->progs.on_spidev_write,
			   &skel->links.on_spidev_write, "spidev_write");
		try_attach(skel->progs.on_spidev_ioctl,
			   &skel->links.on_spidev_ioctl, "spidev_ioctl");
	}

	rb = ring_buffer__new(bpf_map__fd(skel->maps.events),
			      on_event, NULL, NULL);
	if (!rb) {
		fprintf(stderr, "ring_buffer__new failed\n");
		err = -1;
		goto out;
	}

	signal(SIGINT,  on_sig);
	signal(SIGTERM, on_sig);

	sample_clock_anchor();

	fprintf(stderr, "Tracing SPI");
	if (filter_bus >= 0) fprintf(stderr, " bus=%d", filter_bus);
	if (filter_cs  >= 0) fprintf(stderr, " cs=%d",  filter_cs);
	fprintf(stderr, " ... Ctrl-C to exit.\n");

	while (!stop) {
		err = ring_buffer__poll(rb, 200 /* ms */);
		if (err == -EINTR) { err = 0; break; }
		if (err < 0) {
			fprintf(stderr, "ring_buffer__poll: %d\n", err);
			break;
		}
	}

out:
	ring_buffer__free(rb);
	spi_snoop_bpf__destroy(skel);
	return err < 0 ? 1 : 0;
}
