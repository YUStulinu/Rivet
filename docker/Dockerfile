# The build environment for everything that runs *inside* the emulator: a RISC-V cross toolchain,
# the tools to build Linux, OpenSBI, busybox and the riscv-tests ISA suite, and QEMU as a reference.
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential gcc-riscv64-linux-gnu binutils-riscv64-linux-gnu libc6-dev-riscv64-cross \
        bc bison flex libssl-dev libelf-dev cpio rsync kmod \
        wget ca-certificates git python3 xz-utils bzip2 file \
        device-tree-compiler e2fsprogs \
        qemu-system-misc \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /work
