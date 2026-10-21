#!/usr/bin/env bash
# Builds the guest software into /rivet/images (run inside the container, see scripts/build_images.ps1):
#   fw_jump.bin   OpenSBI, the M-mode firmware (SBI implementation), jumping to 0x80200000
#   Image         Linux 6.12 (riscv defconfig, no modules), System.map for the debugger's symbols
#   rootfs.img    an ext2 root file system: busybox, an init script, CoreMark
#   isa/          the riscv-tests ISA suite (rv64ui/um/ua/uf/ud/uc/si/mi, -p and -v variants)
# Sources and build trees stay in /build (a Docker volume), so reruns are incremental. RIVET_OUT and
# RIVET_BUILD override the two directories (CI runs the script directly on an Ubuntu runner).
set -euo pipefail
OUT=${RIVET_OUT:-/rivet/images}
BUILD=${RIVET_BUILD:-/build}
mkdir -p "$OUT" "$BUILD"
cd "$BUILD"
export ARCH=riscv CROSS_COMPILE=riscv64-linux-gnu-
JOBS=$(nproc)

KVER=6.12
if [ ! -d linux-$KVER ]; then
  wget -q https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-$KVER.tar.xz
  tar xf linux-$KVER.tar.xz
fi
if [ ! -f "$OUT/Image" ]; then
  cd linux-$KVER
  make defconfig
  # Everything the emulated board needs is built in; no modules, no debug info.
  ./scripts/config --disable MODULES --disable DEBUG_INFO --enable DEBUG_INFO_NONE \
    --enable VIRTIO_MMIO --enable VIRTIO_BLK --enable VIRTIO_NET --enable SERIAL_8250 --enable SERIAL_8250_CONSOLE \
    --enable SERIAL_OF_PLATFORM --enable EXT2_FS --enable EXT4_FS --enable SIFIVE_PLIC --enable RISCV_TIMER
  make olddefconfig
  make -j"$JOBS" Image
  cp arch/riscv/boot/Image System.map .config "$OUT/"
  mv "$OUT/.config" "$OUT/linux.config"
  cd "$BUILD"
fi

if [ ! -f "$OUT/fw_jump.bin" ]; then
  [ -d opensbi ] || git clone -q --depth 1 -b v1.5.1 https://github.com/riscv-software-src/opensbi
  make -C opensbi -j"$JOBS" PLATFORM=generic FW_JUMP_ADDR=0x80200000 FW_TEXT_START=0x80000000
  cp opensbi/build/platform/generic/firmware/fw_jump.bin opensbi/build/platform/generic/firmware/fw_jump.elf "$OUT/"
fi

BBVER=1.36.1
if [ ! -f "$OUT/rootfs.img" ]; then
  if [ ! -d busybox-$BBVER ]; then
    wget -q https://busybox.net/downloads/busybox-$BBVER.tar.bz2
    tar xf busybox-$BBVER.tar.bz2
  fi
  cd busybox-$BBVER
  make defconfig
  sed -i 's/^# CONFIG_STATIC is not set/CONFIG_STATIC=y/; s/^CONFIG_TC=y/# CONFIG_TC is not set/' .config
  make -j"$JOBS"
  rm -rf "$BUILD/rootfs" && make CONFIG_PREFIX="$BUILD/rootfs" install
  cd "$BUILD"
  [ -d coremark ] || git clone -q --depth 1 https://github.com/eembc/coremark
  riscv64-linux-gnu-gcc -O2 -static -Icoremark -Icoremark/posix -DPERFORMANCE_RUN=1 -DITERATIONS=0 \
    -DFLAGS_STR='"-O2 -static"' coremark/core_*.c coremark/posix/core_portme.c -o "$BUILD/rootfs/bin/coremark" -lrt
  R="$BUILD/rootfs"
  mkdir -p $R/proc $R/sys $R/dev $R/tmp $R/etc/init.d $R/root $R/var/run
  cat > $R/etc/inittab <<'EOF'
::sysinit:/etc/init.d/rcS
::respawn:-/bin/sh
::ctrlaltdel:/sbin/reboot
::shutdown:/bin/umount -a -r
EOF
  cat > $R/etc/init.d/rcS <<'EOF'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null
mount -t tmpfs tmpfs /tmp
hostname rivet
ip link set lo up
if ip link show eth0 >/dev/null 2>&1; then
  ip link set eth0 up
  udhcpc -i eth0 -q -t 3 -n -s /etc/udhcpc.script >/dev/null 2>&1
fi
echo
echo "Welcome to Rivet: $(uname -sr) on $(cat /proc/cpuinfo | grep -m1 isa | cut -d: -f2)"
echo
EOF
  cat > $R/etc/udhcpc.script <<'EOF'
#!/bin/sh
case "$1" in
  bound|renew)
    ip addr flush dev $interface
    ip addr add $ip/${mask:-24} dev $interface
    [ -n "$router" ] && ip route add default via ${router%% *}
    [ -n "$dns" ] && { for d in $dns; do echo "nameserver $d"; done > /etc/resolv.conf; }
    ;;
esac
EOF
  chmod +x $R/etc/init.d/rcS $R/etc/udhcpc.script
  echo 'root::0:0:root:/root:/bin/sh' > $R/etc/passwd
  echo 'export PS1="\u@\h:\w# "' > $R/etc/profile
  rm -f "$OUT/rootfs.img"
  mke2fs -q -t ext2 -d $R -L rootfs "$OUT/rootfs.img" 64M
fi

if [ ! -d "$OUT/isa" ]; then
  [ -d riscv-tests ] || git clone -q --recursive https://github.com/riscv-software-src/riscv-tests
  make -C riscv-tests/isa -k -j"$JOBS" XLEN=64 RISCV_PREFIX=riscv64-linux-gnu- \
    rv64ui rv64um rv64ua rv64uf rv64ud rv64uc rv64si rv64mi || true
  mkdir -p "$OUT/isa"
  for f in riscv-tests/isa/rv64*-p-* riscv-tests/isa/rv64*-v-*; do
    case "$f" in *.dump) ;; *) [ -x "$f" ] && cp "$f" "$OUT/isa/";; esac
  done
fi

ls -la "$OUT" | head -20
echo "isa tests: $(ls "$OUT/isa" | wc -l)"
