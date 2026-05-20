# spi-snoop

Log every SPI bus transaction on a Linux system via eBPF — bus number,
chip-select, transfer length, mode/speed, hex dump of tx/rx payload, and
(optionally) the originating `spidev` syscall and userspace process.

Two implementations are included:

| File | Use it when |
| --- | --- |
| `spi-snoop.c` + `spi-snoop.bpf.c` | You want a single CO-RE binary to drop on an embedded target with no clang/llvm/bpftrace installed. Built once, runs on any kernel that exposes BTF and the SPI tracepoints. |
| `spi-snoop.bt` | You have `bpftrace` available and want a one-file script you can `vim` and rerun. Same output, no build step. |

Both attach to the same probe points and produce the same event stream.

## Why not just ftrace / dynamic_debug?

The kernel already exposes the `spi:spi_message_start/done` and
`spi:spi_transfer_start/stop` tracepoints, and `echo 'file spi* +p' >
/sys/kernel/debug/dynamic_debug/control` will print driver chatter. The
gap this tool fills:

- correlates each bus transaction with the **spidev userspace syscall**
  (`read`/`write`/`ioctl`, including `SPI_IOC_MESSAGE(n)` decoding) and
  the originating pid/comm
- streams events out a BPF ring buffer with timestamps and hex payload
  in one place — no `trace-cmd report` post-processing
- ships as a single CO-RE binary, suitable for read-only embedded rootfs

A quick search of BCC's `tools/`, bpftrace's `tools/`, and GitHub turned
up no existing equivalent at the time of writing.

## Sample output

```
14:22:07.143521 SYSC ioctl           pid=812 comm=flashtool SPI_IOC_MESSAGE n_xfers=2
14:22:07.143612 MSG  start  bus=0  cs=0
14:22:07.143618 XFER tx    bus=0  cs=0  len=4 speed=10000000 mode=0x0 bits=8 tx=9f000000
14:22:07.143701 XFER rx    bus=0  cs=0  len=4 rx=00ef401800
14:22:07.143704 MSG  done   bus=0  cs=0  actual_length=4 status=0
```

Each transfer dumps up to 64 bytes of payload; truncated transfers are
flagged as `…(captured/total)`.

## Quick start

### Option A — bpftrace one-liner (no build)

```sh
sudo bpftrace spi-snoop.bt           # all SPI buses
sudo bpftrace spi-snoop.bt 0         # only bus 0
sudo bpftrace spi-snoop.bt 0 1       # only bus 0, chip-select 1

sudo BPFTRACE_MAX_STRLEN=256 bpftrace spi-snoop.bt   # bigger hex dump
```

### Option B — build the CO-RE binary

Dependencies on the **build host**: `clang` (>= 12), `bpftool`,
`llvm-strip`, `libbpf-dev`, `libelf-dev`, `zlib1g-dev`, and a kernel
with BTF exposed at `/sys/kernel/btf/vmlinux`.

```sh
make
sudo ./spi-snoop            # all buses, all chip-selects
sudo ./spi-snoop -b 0 -c 0  # just /dev/spidev0.0
sudo ./spi-snoop -q         # skip the spidev syscall events
```

`spi-snoop -h` lists all flags.

## Kernel requirements (build host *and* deployment target)

```
CONFIG_BPF=y
CONFIG_BPF_SYSCALL=y
CONFIG_BPF_EVENTS=y
CONFIG_KPROBES=y
CONFIG_DEBUG_INFO=y
CONFIG_DEBUG_INFO_BTF=y    # the one that's often off — required for CO-RE
CONFIG_SPI=y
CONFIG_SPI_SPIDEV=y        # =m is fine; the spidev kprobes attach lazily
```

Verify the target with:

```sh
ls /sys/kernel/btf/vmlinux       # must exist
zcat /proc/config.gz | grep BTF
```

The `spidev_{read,write,ioctl}` kprobes are best-effort — if the spidev
module isn't loaded the userspace tool warns and continues with just the
core SPI tracepoints.

## Building cross / Yocto

`spi-snoop_1.0.bb` is a working recipe. Drop it (plus the three source
files) into a layer at:

```
meta-yourlayer/recipes-devtools/spi-snoop/
    spi-snoop_1.0.bb
    files/
        Makefile
        spi-snoop.bpf.c
        spi-snoop.c
```

then `IMAGE_INSTALL:append = " spi-snoop"`. The recipe pulls BTF from
`STAGING_KERNEL_BUILDDIR/vmlinux` so the CO-RE field offsets match the
deployed kernel, and fails fast with a clear message if the kernel was
built without `CONFIG_DEBUG_INFO_BTF`.

Layer deps:
- `meta-openembedded/meta-oe` (for `bpftool-native`)
- `meta-clang` (for `clang-native`)

## Portability note: kernel < 6.6

`struct spi_device.chip_select` became a `u8[SPI_CS_CNT_MAX]` array in
v6.6. The BPF source targets that layout (`chip_select[0]`).

If you build on a host with a pre-6.6 kernel **and** let the Makefile
regenerate `vmlinux.h` from the host's BTF, the compile will fail.
Either:

- point at the target kernel's BTF: `make VMLINUX_BTF=/path/to/target/vmlinux`, or
- commit a `vmlinux.h` generated from a >= 6.6 kernel and don't `make clean`, or
- on a strictly pre-6.6 target, change `chip_select[0]` → `chip_select` in `spi-snoop.bpf.c`.

Once the `.bpf.o` compiles, CO-RE handles runtime relocation against
whatever kernel actually loads it.

## Limitations

- Payload capture is capped at 64 bytes per transfer (kernel tracepoint
  truncates to `SPI_TRACE_TRUNC_LEN` regardless).
- DMA-only controllers that hand a scatterlist directly to hardware
  without populating `xfer->tx_buf`/`rx_buf` will show `len=` with empty
  payload. The transfer itself is still timed.
- Filtering on bus/cs happens in the BPF program; filtering on pid/comm
  is left to `grep`.

## License

GPL-2.0 (the BPF object must be GPL-licensed to use kernel tracing
helpers). The userspace loader and bpftrace script are GPL-2.0 too for
consistency.
