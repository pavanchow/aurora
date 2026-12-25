# Whole-RAM canary check (QEMU)

`scripts/physical-memory-test.py` is an external check over the complete declared
QEMU guest RAM range, independent of the kernel's residue scanner. The first
physical Pi 4 boot (see BOARD-PORT.md) is a separate selftest result and does not
upgrade this QEMU-only oracle to a physical full-RAM result.

It boots the default kernel with a QMP socket, starts a session, writes a fresh
20-byte random value (a 40-character hex string) to command history, puts the same
value in the vault, stops
the vCPUs, and uses HMP `pmemsave` to dump the full 512 MiB range from
`0x40000000` to `0x60000000`. The script asserts the `[session] started` and `[vault] put` markers and the
ciphertext length, then scans the dump for the canary. After `wipe`,
the same full dump contains no occurrence.

Latest run:

```
[physmem] QEMU declared RAM: 0x40000000..0x60000000 (512 MiB)
[physmem] pre-wipe occurrences: 3
[physmem] post-wipe occurrences: 0
[physmem] PASS: no plaintext canary in the full declared QEMU RAM after the wipe
```

The canary is generated at test time, so it is not present in the kernel's
`.rodata` (the older compile-time `AURORA_SENTINEL` string still is, and will
always match a whole-RAM scan until that string itself is removed). The test
does not establish that every byte of RAM is zero, nor that arbitrary derived
representations of a secret are gone.

## What remains outside this result

This is a QEMU TCG measurement. It does not prove real cache-line geometry,
cache/DMA visibility on silicon, device-internal buffers, SMMU/IOMMU
confinement, cold-RAM retention, speculative state, or a completed wipe across
all of physical memory. The ordinary wipe scrubs its completed body frame after
return, but the wrapper/caller live frames and CPU registers are outside its
range. Secure boot, measured boot, attestation and memory
encryption need a named hardware root and are not established here.

Use `python3 scripts/physical-memory-test.py` after building the default kernel.
The CI job runs it immediately after the one-command demo smoke test.

## Physical Pi 4B post-reset full-RAM scan (not an immediate oracle)

On 2026-12-24, after the physical cache-pressure selftest wipe and its warm reset
to Linux, the reserved log was cleared and page caches dropped. A read-only lab
kernel module then scanned every top-level System RAM range from `/proc/iomem`
for the amnesia sentinel: **8,442,081,280 bytes over 5 ranges, 0 matches**
(`skipped_needle_pages=1`). A positive control module containing the sentinel
produced 3 matches with the same scanner, so the zero result is not vacuous.
The source is [scripts/pi-reserved-log/aurora_scan.c](../scripts/pi-reserved-log/aurora_scan.c)
and the filtered scan output is [raspi4-fullram-scan.log](raspi4-fullram-scan.log).

This is a post-reset result, not an immediate post-wipe oracle: Linux had already
booted and reused RAM before the scan. It complements, rather than replaces, the
QEMU QMP full-RAM dump. The immediate physical oracle and power-cut acceptance
test remain open.

Build the lab module with the Pi's kernel headers
(`make -C /lib/modules/$(uname -r)/build M=$PWD modules` in
`scripts/pi-reserved-log`), then pass every top-level System RAM range from
`/proc/iomem` as page-aligned, end-exclusive `starts=` and `ends=` module arrays.
The module's one decoded needle page is skipped and reported.
