#!/usr/bin/env bash
# Build a sparse one-GiB GPT disk without loop devices.
set -euo pipefail
umask 077
test -f "$1" && test ! -e "$2" || exit 2
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
truncate -s 1G "$work/disk"
sgdisk --clear --new=1:2048:+256M --typecode=1:ef00 --change-name=1:ESP "$work/disk" >/dev/null
sgdisk --verify "$work/disk"
truncate -s 256M "$work/esp"
mkfs.fat -F 32 -n AURORA "$work/esp" >/dev/null
mmd -i "$work/esp" ::/EFI ::/EFI/BOOT
mcopy -i "$work/esp" "$1" ::/EFI/BOOT/BOOTAA64.EFI
dd if="$work/esp" of="$work/disk" bs=1M seek=1 conv=sparse,notrunc status=none
mcopy -i "$work/disk@@1048576" ::/EFI/BOOT/BOOTAA64.EFI "$work/readback"
cmp "$1" "$work/readback"
mv "$work/disk" "$2"
sha256sum "$2"
