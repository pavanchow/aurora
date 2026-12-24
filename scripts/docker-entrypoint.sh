#!/bin/sh
# Boot the bundled Aurora kernel in QEMU. QEMU's -nographic mode puts the
# guest serial console on stdio; the extra arguments are for callers who want
# to pass QEMU options of their own.
set -eu

exec qemu-system-aarch64 \
    -M virt \
    -cpu max \
    -m 512 \
    -nographic \
    -semihosting \
    -global virtio-mmio.force-legacy=false \
    -netdev user,id=n0 \
    -device virtio-net-device,netdev=n0 \
    -kernel /opt/aurora/aurora-kernel.elf \
    "$@"
