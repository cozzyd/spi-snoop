SUMMARY     = "Log SPI bus transactions via eBPF (libbpf CO-RE)"
DESCRIPTION = "Debug tool that streams a hex-dump log of every SPI \
transaction by attaching to the kernel SPI tracepoints and the spidev \
read/write/ioctl entry points.  Built as a CO-RE BPF program so the \
target only needs a BTF-enabled kernel — no LLVM at runtime."
HOMEPAGE    = "https://github.com/cozzyd/spi-snoop"
LICENSE          = "GPL-2.0-only"
LIC_FILES_CHKSUM = "file://${COMMON_LICENSE_DIR}/GPL-2.0-only;md5=801f80980d171dd6425610833a22dbe6"

# --- where to place this recipe in your layer ---
#
#   meta-yourlayer/recipes-devtools/spi-snoop/
#       spi-snoop_1.0.bb           (this file)
#       files/
#           Makefile
#           spi-snoop.bpf.c
#           spi-snoop.c
#
# Then:
#   IMAGE_INSTALL:append = " spi-snoop"
#
# Layer dependencies needed in your bblayers.conf:
#   meta-openembedded/meta-oe              (for bpftool-native)
#   meta-clang                             (for clang-native)
#
# Kernel config the *target* needs (typical scarthgap defaults already
# enable most of these; verify with `bitbake -e virtual/kernel | grep BTF`):
#   CONFIG_BPF=y
#   CONFIG_BPF_SYSCALL=y
#   CONFIG_BPF_EVENTS=y
#   CONFIG_KPROBES=y
#   CONFIG_DEBUG_INFO=y
#   CONFIG_DEBUG_INFO_BTF=y                <-- the one that's often off
#   CONFIG_SPI=y
#   CONFIG_SPI_SPIDEV=y                    (or =m, plus modprobe at runtime)

SRC_URI = "file://Makefile \
           file://spi-snoop.bpf.c \
           file://spi-snoop.c"

S = "${WORKDIR}"

DEPENDS = "libbpf elfutils zlib clang-native bpftool-native"
RDEPENDS:${PN} = "libbpf"

# Need the target kernel built so we can dump its BTF into vmlinux.h.
do_compile[depends] += "virtual/kernel:do_shared_workdir"

# Map TARGET_ARCH to clang's __TARGET_ARCH_<x> macro for the BPF object.
def bpf_target_arch(d):
    arch = d.getVar('TARGET_ARCH')
    return {
        'aarch64':     'arm64',
        'arm':         'arm',
        'x86_64':      'x86',
        'i386':        'x86',
        'i486':        'x86',
        'i586':        'x86',
        'i686':        'x86',
        'powerpc':     'powerpc',
        'powerpc64':   'powerpc',
        'powerpc64le': 'powerpc',
        'mips':        'mips',
        'mipsel':      'mips',
        'mips64':      'mips',
        'mips64el':    'mips',
        'riscv64':     'riscv',
        'riscv32':     'riscv',
    }.get(arch, arch)

EXTRA_OEMAKE = " \
    CC='${CC}' \
    CFLAGS='${CFLAGS}' \
    LDFLAGS='${LDFLAGS}' \
    INCLUDES='-I${STAGING_INCDIR}' \
    CLANG='${STAGING_BINDIR_NATIVE}/clang' \
    BPFTOOL='${STAGING_BINDIR_NATIVE}/bpftool' \
    LLVM_STRIP='${STAGING_BINDIR_NATIVE}/llvm-strip' \
    VMLINUX_BTF='${STAGING_KERNEL_BUILDDIR}/vmlinux' \
    ARCH='${@bpf_target_arch(d)}' \
"

do_configure() {
    # Fail fast with a clear message if the kernel was built without BTF —
    # the vmlinux.h generation will silently produce a useless file otherwise.
    if ! ${STAGING_BINDIR_NATIVE}/bpftool btf dump file \
            ${STAGING_KERNEL_BUILDDIR}/vmlinux format c > /dev/null 2>&1; then
        bbfatal "Kernel vmlinux has no BTF — enable CONFIG_DEBUG_INFO_BTF=y \
in your kernel config (and rebuild virtual/kernel) before building spi-snoop."
    fi
}

do_install() {
    install -d ${D}${bindir}
    install -m 0755 ${S}/spi-snoop ${D}${bindir}/
}

FILES:${PN} = "${bindir}/spi-snoop"
