#!/usr/bin/env bash
# Fetch public, digest-pinned inputs into a fresh private directory.
set -euo pipefail
umask 077
mkdir "$1"
cd "$1"
get(){
    curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 "$1" -o "$2"
    printf '%s  %s\n' "$3" "$2" | shasum -a 256 -c -
}
rpm(){
    get "https://cdn.amazonlinux.com/al2023/blobstore/$1/$2.aarch64.rpm" "$3.rpm" "$1"
}
rpm 26d790a5c73b06454de9d4e6d88775994aceca03d355632eb1b0933db570cc7e kernel6.18-6.18.65-135.196.amzn2023 kernel6.18
rpm df3ed934b0f1a5d732d351886c30abb0d5240ec14aad4a00b062db49c56d1df5 aws-nitro-tpm-tools-2.0.0-1.amzn2023 aws-nitro-tpm-tools
rpm baa594833e25ca3ad91578e98e7c617537e8b6e9a879f92e5bd2259dbb25cec6 systemd-boot-unsigned-252.23-16.amzn2023 systemd-boot-unsigned
get https://github.com/firecracker-microvm/firecracker/releases/download/v1.19.0/firecracker-v1.19.0-aarch64.tgz fc.tgz 73ff6d342a3a318c8c233325dbcbc422ee40713ea174d53c190bf76cd2f6d19d
tar -xOf fc.tgz release-v1.19.0-aarch64/firecracker-v1.19.0-aarch64 > firecracker
printf '%s  %s\n' ac5ea76a9751955a0c181c0fb4574426ff948c10d332eca6fc8a2e01539aa574 firecracker | shasum -a 256 -c -
chmod 700 firecracker
