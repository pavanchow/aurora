#!/usr/bin/env bash
# Run as root in a disposable Debian 13 ARM64 builder. All inputs are local.
set -euo pipefail
export LC_ALL=C
umask 022
case "$1" in
    sandbox|rehearsal) modules=(virtio_pci nsm vmw_vsock_virtio_transport) ;;
    tpm) modules=(efivarfs) ;;
    *) exit 2 ;;
esac
test "$(uname -m)" = aarch64
test "$(id -u)" = 0
src=$(realpath "$2")
bin=$(realpath "$3")
out=$(realpath -m "$4")
test ! -e "$out"
mkdir -p "$out"
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
cd "$temp"
mkdir bin tmp proc dev sys modules
mknod -m 600 dev/console c 5 1
mknod -m 666 dev/null c 1 3
install -m 755 "$bin/$1" init
install -m 444 "$bin/guest.elf" guest.elf
copy_library() {
    install -D -m 755 "$1" "./$1"
}
dependencies() {
    local deps
    deps=$(ldd "$1")
    if grep -q 'not found' <<<"$deps"; then
        printf 'Unresolved dependencies for %s\n' "$1" >&2
        return 1
    fi
    awk '$3 ~ /^\// {print $3} $1 ~ /^\// {print $1}' <<<"$deps" |
    while read -r lib; do copy_library "$lib"; done
}
program() {
    install -m 755 "$1" bin/
    dependencies "$1"
}
program /usr/bin/qemu-system-aarch64
if [[ $1 == tpm ]]; then
    program "$src/usr/bin/nitro-tpm-attest"
    tcti=/lib/aarch64-linux-gnu/libtss2-tcti-device.so.0
    copy_library "$tcti"
    dependencies "$tcti"
    test "$(wc -c <"$bin/nonce")" -eq 32
    install -m 400 "$bin/nonce" nonce
fi
versions=("$src"/lib/modules/*)
test "1" -eq "${#versions[@]}"
v=$(basename "${versions[0]}")
cp "${versions[0]}/vmlinuz" "$out/vmlinuz"
for module in "${modules[@]}"; do
    modprobe -d "$src" -S "$v" --show-depends "$module"
done | awk '$1 == "insmod" && !seen[$2]++ {print $2}' |
while read -r file; do
    dest="modules/$(basename "$file" .zst)"
    zstd -qdc "$file" > "$dest"
    echo "/$dest"
done > order
test -s order
find . -exec touch -h -d @0 {} +
find . -print0 | sort -z | cpio --quiet --null -o -H newc --owner=0:0 --reproducible | gzip -n -4 > "$out/initrd"
cd "$out"
sha256sum vmlinuz initrd
