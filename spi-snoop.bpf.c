// SPDX-License-Identifier: GPL-2.0
/*
 * spi-snoop.bpf.c -- BPF half of spi-snoop.
 *
 * Attaches to the kernel SPI tracepoints (spi_message_start/done,
 * spi_transfer_start/stop) and to spidev_{read,write,ioctl} kprobes, then
 * streams events (with up to SPI_DUMP_MAX bytes of tx/rx payload) into a
 * BPF ring buffer for the userspace loader to drain.
 *
 * Builds as a CO-RE program: the same .bpf.o runs on any kernel that has
 * BTF (CONFIG_DEBUG_INFO_BTF=y) and the matching tracepoints/symbols.
 *
 * Notes on portability:
 *   - struct spi_device.chip_select became an array (u8[SPI_CS_CNT_MAX]) in
 *     v6.6; this source targets that layout and reads chip_select[0].
 *     On <6.6 kernels, drop the [0].
 *   - bus_num is read via msg->spi->controller->bus_num.  The "controller"
 *     field has been the canonical name since v4.13.
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

#define SPI_DUMP_MAX  64
#define TASK_COMM_LEN 16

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
	__u32 kind;            /* enum spi_event_kind */
	__s32 bus_num;
	__s32 chip_select;
	__u32 len;             /* full transfer length, may exceed data_len */
	__u32 speed_hz;
	__u32 mode;
	__u32 bits_per_word;
	__u32 actual_length;   /* MSG_DONE */
	__u32 ioctl_cmd;       /* SYSC_IOCTL */
	__u32 syscall_len;     /* SYSC_READ / SYSC_WRITE count arg */
	__u32 data_len;        /* bytes captured into data[] */
	__s32 status;          /* MSG_DONE */
	char  comm[TASK_COMM_LEN];
	__u8  data[SPI_DUMP_MAX];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

/* Set by the userspace loader before load.  -1 = no filter. */
const volatile int  filter_bus = -1;
const volatile int  filter_cs  = -1;
const volatile bool include_syscalls = true;

static __always_inline bool bus_cs_match(int bus, int cs)
{
	if (filter_bus >= 0 && bus != filter_bus) return false;
	if (filter_cs  >= 0 && cs  != filter_cs)  return false;
	return true;
}

static __always_inline struct spi_event *evt_reserve(__u32 kind)
{
	struct spi_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) return NULL;
	e->ts_ns          = bpf_ktime_get_ns();
	e->pid            = bpf_get_current_pid_tgid() >> 32;
	e->kind           = kind;
	e->bus_num        = -1;
	e->chip_select    = -1;
	e->len            = 0;
	e->speed_hz       = 0;
	e->mode           = 0;
	e->bits_per_word  = 0;
	e->actual_length  = 0;
	e->ioctl_cmd      = 0;
	e->syscall_len    = 0;
	e->data_len       = 0;
	e->status         = 0;
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
	return e;
}

static __always_inline int read_bus_cs(struct spi_message *msg,
				       int *bus, int *cs)
{
	struct spi_device     *dev;
	struct spi_controller *ctlr;
	u8 cs0;

	dev  = BPF_CORE_READ(msg, spi);
	if (!dev) return -1;
	ctlr = BPF_CORE_READ(dev, controller);
	if (!ctlr) return -1;
	*bus = (int)BPF_CORE_READ(ctlr, bus_num);
	cs0  = BPF_CORE_READ(dev,  chip_select[0]);
	*cs  = (int)cs0;
	return 0;
}

/* ---------- SPI core tracepoints ---------- */

SEC("tp_btf/spi_message_start")
int BPF_PROG(on_spi_message_start, struct spi_message *msg)
{
	int bus, cs;
	struct spi_event *e;

	if (read_bus_cs(msg, &bus, &cs) < 0) return 0;
	if (!bus_cs_match(bus, cs))          return 0;

	e = evt_reserve(EVT_MSG_START);
	if (!e) return 0;
	e->bus_num     = bus;
	e->chip_select = cs;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/spi_message_done")
int BPF_PROG(on_spi_message_done, struct spi_message *msg)
{
	int bus, cs;
	struct spi_event *e;

	if (read_bus_cs(msg, &bus, &cs) < 0) return 0;
	if (!bus_cs_match(bus, cs))          return 0;

	e = evt_reserve(EVT_MSG_DONE);
	if (!e) return 0;
	e->bus_num       = bus;
	e->chip_select   = cs;
	e->actual_length = BPF_CORE_READ(msg, actual_length);
	e->status        = BPF_CORE_READ(msg, status);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/spi_transfer_start")
int BPF_PROG(on_spi_transfer_start,
	     struct spi_message *msg, struct spi_transfer *xfer)
{
	int bus, cs;
	struct spi_event *e;
	const void *tx;
	__u32 len, n;

	if (read_bus_cs(msg, &bus, &cs) < 0) return 0;
	if (!bus_cs_match(bus, cs))          return 0;

	tx  = BPF_CORE_READ(xfer, tx_buf);
	len = BPF_CORE_READ(xfer, len);

	e = evt_reserve(EVT_XFER_TX);
	if (!e) return 0;
	e->bus_num       = bus;
	e->chip_select   = cs;
	e->len           = len;
	e->speed_hz      = BPF_CORE_READ(xfer, speed_hz);
	e->bits_per_word = BPF_CORE_READ(xfer, bits_per_word);
	e->mode          = BPF_CORE_READ(msg,  spi, mode);

	if (tx && len) {
		n = len < SPI_DUMP_MAX ? len : SPI_DUMP_MAX;
		if (bpf_probe_read_kernel(e->data, n, tx) == 0)
			e->data_len = n;
	}
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/spi_transfer_stop")
int BPF_PROG(on_spi_transfer_stop,
	     struct spi_message *msg, struct spi_transfer *xfer)
{
	int bus, cs;
	struct spi_event *e;
	void *rx;
	__u32 len, n;

	if (read_bus_cs(msg, &bus, &cs) < 0) return 0;
	if (!bus_cs_match(bus, cs))          return 0;

	rx  = BPF_CORE_READ(xfer, rx_buf);
	len = BPF_CORE_READ(xfer, len);

	e = evt_reserve(EVT_XFER_RX);
	if (!e) return 0;
	e->bus_num     = bus;
	e->chip_select = cs;
	e->len         = len;

	if (rx && len) {
		n = len < SPI_DUMP_MAX ? len : SPI_DUMP_MAX;
		if (bpf_probe_read_kernel(e->data, n, rx) == 0)
			e->data_len = n;
	}
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/* ---------- spidev userspace syscall boundary ---------- */

SEC("kprobe/spidev_read")
int BPF_KPROBE(on_spidev_read, struct file *filp, char *buf, size_t count)
{
	struct spi_event *e;
	if (!include_syscalls) return 0;
	e = evt_reserve(EVT_SYSC_READ);
	if (!e) return 0;
	e->syscall_len = (__u32)count;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("kprobe/spidev_write")
int BPF_KPROBE(on_spidev_write, struct file *filp, const char *buf, size_t count)
{
	struct spi_event *e;
	if (!include_syscalls) return 0;
	e = evt_reserve(EVT_SYSC_WRITE);
	if (!e) return 0;
	e->syscall_len = (__u32)count;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("kprobe/spidev_ioctl")
int BPF_KPROBE(on_spidev_ioctl,
	       struct file *filp, unsigned int cmd, unsigned long arg)
{
	struct spi_event *e;
	if (!include_syscalls) return 0;
	e = evt_reserve(EVT_SYSC_IOCTL);
	if (!e) return 0;
	e->ioctl_cmd = cmd;
	bpf_ringbuf_submit(e, 0);
	return 0;
}
