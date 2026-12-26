#!/usr/bin/env bash
# Build the current clean commit in two clean worktrees with the pinned toolchain,
# generate the SBOM, and require all five packaged files to be byte-identical.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOOLCHAIN="${RUST_TOOLCHAIN:-1.101.0}"
TARGET="aarch64-unknown-none-softfloat"

if [ -n "$(git -C "$ROOT" status --porcelain)" ]; then
    echo "refusing: commit or stash working-tree changes first" >&2
    exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
    echo "python3 is required" >&2
    exit 1
fi
if command -v rustup >/dev/null 2>&1; then
    rustup target add "$TARGET" --toolchain "$TOOLCHAIN" >/dev/null 2>&1 || true
fi

tmp="$(mktemp -d "${TMPDIR:-/tmp}/aurora-repro.XXXXXX")"
cleanup() {
    git -C "$ROOT" worktree remove --force "$tmp/a" >/dev/null 2>&1 || true
    git -C "$ROOT" worktree remove --force "$tmp/b" >/dev/null 2>&1 || true
    rm -rf "$tmp"
}
trap cleanup EXIT

git -C "$ROOT" worktree add --detach "$tmp/a" HEAD >/dev/null
git -C "$ROOT" worktree add --detach "$tmp/b" HEAD >/dev/null
export RUSTUP_TOOLCHAIN="$TOOLCHAIN"
export SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH="$(git -C "$ROOT" log -1 --format=%ct)"

for side in a b; do
    (cd "$tmp/$side" && ./scripts/package-release.sh >"$tmp/build-$side.log" 2>&1)
    (cd "$tmp/$side" && python3 scripts/generate-sbom.py \
        --dist dist --checksums dist/SHA256SUMS >"$tmp/sbom-$side.log" 2>&1)
done

version=$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$ROOT/kernel/Cargo.toml" | head -1)
files=(
    "aurora-kernel-v${version}-aarch64.elf"
    "aurora-v${version}-qemu-aarch64.tar.gz"
    "aurora-v${version}-raspi4b-selftest.img"
    "aurora-v${version}-sbom.cdx.json"
    "SHA256SUMS"
)
for f in "${files[@]}"; do
    cmp "$tmp/a/dist/$f" "$tmp/b/dist/$f"
    echo "identical: $f"
done
fingerprint=$(python3 "$ROOT/scripts/verify-release-assets.py" "v$version" "$tmp/a/dist")
echo "fingerprint=$fingerprint"
echo "reproducible: all ${#files[@]} files match at ${SOURCE_DATE_EPOCH}"
