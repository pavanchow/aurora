#!/usr/bin/env bash
# Local firmware checks only. No AWS or NitroTPM evidence.
set -euo pipefail
umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp "$1" "$work/vars"
limit=65
if [[ ${3:-} == load-check ]]; then limit=115; fi
timeout -k 5 "$limit" qemu-system-aarch64 -machine virt,gic-version=3,highmem=off \
    -accel tcg -cpu max -m 2048 -smp 1 -nodefaults -no-reboot -nic none \
    -nographic -serial stdio -monitor none \
    -drive if=pflash,format=raw,unit=0,file=/usr/share/AAVMF/AAVMF_CODE.secboot.fd,readonly=on \
    -drive if=pflash,format=raw,unit=1,file="$work/vars" \
    -drive if=none,format=raw,snapshot=on,file="$2",id=d0 \
    -device nvme,serial=BENCH,drive=d0 </dev/null
