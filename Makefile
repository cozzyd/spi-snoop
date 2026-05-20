# spi-snoop Makefile
#
# Standalone use (build on the host where you'll run it):
#   make
#   sudo ./spi-snoop
#
# Cross-compile use (e.g. from the Yocto recipe — see spi-snoop_1.0.bb):
# all of these are overridable from the environment / make args:
#
#   CC           target C compiler                       (default: cc)
#   CFLAGS       target compile flags                    (default: -O2 -g -Wall)
#   LDFLAGS      target link flags                       (default: empty)
#   INCLUDES     extra -I flags for both BPF & userspace (default: empty)
#   CLANG        host clang (BPF backend)                (default: clang)
#   BPFTOOL      host bpftool                            (default: bpftool)
#   LLVM_STRIP   host llvm-strip                         (default: llvm-strip)
#   VMLINUX_BTF  path to a vmlinux file with .BTF
#                                            (default: /sys/kernel/btf/vmlinux)
#   ARCH         BPF target arch macro (x86, arm64, arm, riscv, ...)
#                                            (default: derived from `uname -m`)

CC         ?= cc
CFLAGS     ?= -O2 -g -Wall
LDFLAGS    ?=
INCLUDES   ?=

CLANG      ?= clang
BPFTOOL    ?= bpftool
LLVM_STRIP ?= llvm-strip

VMLINUX_BTF ?= /sys/kernel/btf/vmlinux

ARCH ?= $(shell uname -m | sed \
	-e 's/x86_64/x86/' \
	-e 's/aarch64/arm64/' \
	-e 's/armv[0-9]\+l/arm/' \
	-e 's/ppc64le/powerpc/' \
	-e 's/mips.*/mips/' \
	-e 's/riscv64/riscv/')

LIBS    = -lbpf -lelf -lz

BPF_CFLAGS = -O2 -g -target bpf -mcpu=v3 \
	-D__TARGET_ARCH_$(ARCH) \
	-Wall -Wno-compare-distinct-pointer-types -Wno-pointer-sign \
	$(INCLUDES) -I.

.PHONY: all clean
all: spi-snoop

vmlinux.h:
	@echo "  BTF DUMP  $(VMLINUX_BTF) -> $@"
	$(BPFTOOL) btf dump file $(VMLINUX_BTF) format c > $@

spi-snoop.bpf.o: spi-snoop.bpf.c vmlinux.h
	@echo "  BPF       $@"
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@
	$(LLVM_STRIP) -g $@ 2>/dev/null || true

spi-snoop.skel.h: spi-snoop.bpf.o
	@echo "  SKEL      $@"
	$(BPFTOOL) gen skeleton $< > $@

spi-snoop: spi-snoop.c spi-snoop.skel.h
	@echo "  CC        $@"
	$(CC) $(CFLAGS) $(INCLUDES) -I. $(LDFLAGS) $< -o $@ $(LIBS)

clean:
	rm -f spi-snoop spi-snoop.bpf.o spi-snoop.skel.h vmlinux.h
