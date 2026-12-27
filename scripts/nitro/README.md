# Disposable launch checks on AWS

These host tools exercise two independent paths with the existing
[attested-session guest](../../kernel/src/attested_session.rs). They never
accept a user secret. See [what can be measured](../../docs/NITRO-LAUNCH.md)
for the trust boundary. A local success supplies no live AWS evidence.

## Prepare locally

On the verifier, use Go 1.27.3, Python 3, QEMU with AArch64 TCG and the Rust
toolchain and target in [experiments.json](../experiments.json).
Choose an absolute, fresh private directory outside the checkout.

```sh
umask 077
export GOTOOLCHAIN=go1.27.3
./scripts/nitro/check.sh "$D"
./scripts/nitro/image/inputs.sh "$D/inputs"
openssl rand -out "$D/nonce" 32
```

The check runs Go tests under the race detector, boots real Aurora guests
against a **test-only** attester and exercises signed verifier fixtures.
It builds native verifiers and static ARM64 launchers. The download script
pins three Amazon Linux packages and Firecracker, checking the archive and
the extracted executable. Generate a fresh nonce per measured UKI. Its
contents will be public to the measured system. Keep the local copy.

### ARM builder

Use a disposable Debian 13 ARM64 VM with no credentials or host mounts.
Install the following packages, then transfer only the `image` scripts,
three public RPMs under `inputs` and the files `guest.elf`, `sandbox`,
`rehearsal`, `tpm` and `nonce` under `bins`. Do not transfer verifier state.
Run as root inside this builder. The build creates device nodes without
mounting any image or changing the builder's firmware.

```sh
apt-get install --no-install-recommends rpm2cpio cpio kmod zstd qemu-system-arm \
    qemu-efi-aarch64 python3-virt-firmware python3-pefile binutils python3 \
    libtss2-tcti-device0t64 libtss2-tctildr0t64 libtss2-esys-3.0.2-0t64 \
    systemd-ukify efitools sbsigntool openssl uuid-runtime gdisk dosfstools mtools
mkdir extract
(cd extract && for f in ../inputs/*.rpm; do rpm2cpio "$f" | cpio -idm --quiet; done)
depmod -b "$PWD/extract" "$(basename extract/lib/modules/*)"
bash image/initrd.sh sandbox extract bins sandbox
bash image/initrd.sh rehearsal extract bins rehearsal
modprobe vhost_vsock
python3 image/probe.py sandbox
bash image/initrd.sh tpm extract bins tpm
bash image/uki.sh extract tpm uki
bash image/disk.sh uki/BOOTAA64.EFI uki/trusted.raw
bash image/disk.sh uki/other.efi uki/refused.raw
bash image/firmware.sh uki/variables.fd uki/trusted.raw > approved.log 2>&1
bash image/firmware.sh uki/variables.fd uki/refused.raw > refused.log 2>&1
```

The vsock probe needs an unused CID 16, port 5005 and `/dev/vhost-vsock`.
It checks for an explicit missing NSM failure and poweroff. A timeout fails
the test. It exercises the actual Sandbox initrd under QEMU's UEFI and ACPI
device model with a local console. The separate rehearsal program runs the
inner challenge without any attestation and is excluded from hardware images.
To run it in the builder use the same launcher arguments as in
[probe.py](image/probe.py), with the rehearsal initrd and no vsock device.

For the trusted disk, look for Secure Boot enabled, Setup Mode off, the
Aurora self-test and the expected missing-instance refusal. For the other
disk, the firmware can idle until the host timeout (status 124). Require
an explicit boot-disk denial and no launcher output. Timeout alone is
inconclusive. UKI signing uses fresh temporary keys and the AL2023 EFI stub.
Only the PK, KEK, db and dummy dbx databases go into `uefi.aws`. Rebuilds
change the keys, nonce, FAT and GPT identities and expected measurements.
The Debian packages are part of the trusted build and can also change.
Verify the exact images for each run.

Return the two directories as `$D/local/sandbox` and `$D/local/uki`,
retaining the logs and digests. The operator should inspect the contents of
each initrd and the embedded kernel, command line and loader. Do not use
values obtained from the test parent as the reference image.

## Keep cloud work bounded

No script in this directory creates cloud resources. The local checks,
download and build commands require no cloud account. The following
procedures assume a separate operator with a private resource ledger,
a working deletion path and a cost limit. Before starting, verify account,
region, available quota, credentials covering cleanup, retention policies
and current prices. Use one temporary instance at a time. Cap retries and
allow for storage, snapshot APIs, data transfer and public address time.

Give the instance a host-independent expiry even if firmware never boots.
One option is a single-instance CloudFormation stack with a bounded
[creation signal timeout](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-attribute-creationpolicy.html),
no success signal, an overall create deadline and
[deletion on failure](https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_CreateStack.html).
Delete the stack explicitly on teardown. Track every other resource
separately. An expiry policy does not confirm deletion or bound an invoice.

## 29.14 first

On the verifier prepare the approved and changed-command-line profiles.
[Offline image checks](image/README.md) explain the measurement formulas
and independent reference tool. The control adds `quiet` to the boot
arguments and leaves the guest binaries alone.

```sh
S="$D/local/sandbox"
for option in normal control; do
    set -- --kernel "$S/vmlinuz" --initrd "$S/initrd" --out "$S"
    if [ "$option" = control ]; then set -- "$@" --control; fi
    python3 scripts/nitro/image/prepare.py "$@"
    python3 scripts/nitro/image/prepare.py "$@" --check
done
```

Use a fresh, supported Graviton parent with Enclaves enabled, a supported
6.18 kernel, one free whole core, a 3 GiB pool on node zero and a free slot.
Follow [AWS's parent setup](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/nitro-sandboxes-run-firecracker.html)
through pool verification. Use no instance role or attached persistent data.
Disable default outbound traffic, require IMDSv2 and restrict management
access to the verifier. Enable automatic termination, cap the runtime,
and record the AWS launch identity privately as `PARENT`.

Install the pinned executable at `/usr/local/bin/firecracker` on that
parent. In a root-only `/run/aurora` place only `vmlinuz`, `initrd`,
`sandbox.json`, `control.json` and [relay.py](image/relay.py). Verify
their hashes before enrollment. The relay needs local device access.
Set `TRANSPORT` to an operator-controlled local executable whose sole
argument is `normal` or `image`. It runs `python3 -B /run/aurora/relay.py`
with that argument on the authenticated parent, forwarding binary stdin
and stdout without a terminal, diagnostics or forwarded credentials.
It must propagate the remote exit status. The verifier trusts this local
executable as part of the verifier host. It treats the returned data as
untrusted. Never expose a public relay.

```sh
trial() {
    name=$1
    kind=$2
    config=normal
    shift 2
    if [ "$kind" = image ]; then config=image; fi
    "$D/verify" -elf "$D/guest.elf" -parent "$PARENT" -case "$kind" \
        -pcrs "$S/pcrs.json" -devices "$D/devices.json" -out "$D/$name" \
        "$@" -- "$TRANSPORT" "$config"
}
set -e
trial calibration enroll
```

**Stop before issuance.** Inspect the trusted parent setup and exact
device configuration. Check that the recorded PCR6 equals the value
predicted from the local image. The verifier also enforces this before
release. Approve the enrolled PCR5 only for that exact configuration.
Abort and clean up if the device set was unknown or untrusted.
The trial continues with the same `trial` function after that review.

```sh
trial first issue
trial prior replay -previous "$D/first/start"
trial changed-key key
trial changed-challenge nonce
trial changed-signature signature
trial changed-image image -other "$S/other.json"
trial changed-proof proof
trial changed-receipt receipt
trial last issue
```

The first run always withholds. Only PCR5 is learned from the parent configuration.
Run the replay control while the prior document is fresh. A successful
control requires a genuine current session and the exact binding, signature
or PCR refusal for that trial. Message truncation, a failed transport or an unverified exit cannot
qualify. The private record `start` holds nonce (32 bytes), public key
(32 bytes) and the first COSE document. `envelope` and `proof` are the
wire payloads, both empty on a confirmed refusal. `exit` is the second
COSE document. These allow rechecking signed bindings, not recovery of
the random token or independent recomputation of its HMAC. Never publish
these files. Verify that no slot remains in use and remove the parent
and its resources before proceeding.

## 29.11 second

Use a fresh private AMI from the checked GPT disk. One option is a
one-GiB EBS direct snapshot with 512 KiB blocks. Write nonzero blocks,
authenticate each checksum, complete the snapshot, then compare the
full block map and read back every written block. The EC2 and EBS APIs
can disagree briefly about snapshot visibility. Recheck ownership and
state by ID before a bounded retry. Register an ARM64 HVM
AMI with ENA, UEFI, NitroTPM v2.0, root `/dev/xvda` and delete-on-termination.
Supply the exact pre-encoded `uefi.aws` without another base64 conversion.
Check the returned UEFI store against the build. Follow the
[AWS registration guide](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/create-ami-with-uefi-secure-boot.html).
Use a supported Graviton instance, no role, no public address, no
management key, no data disk, no inbound or outbound rules and IMDS
disabled. Bound the instance lifetime independently of the guest.

Save the base64 `UefiData` field from the instance's
[GetInstanceUefiData](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_GetInstanceUefiData.html)
response privately. Check the returned instance identity against the
launch record before using it. In the disposable builder, set `reference`
to the local `uki/uefi.aws` for each direct boot or `load/uefi.aws` for
the diagnostic. Set `fetched` to the corresponding instance readback.
Run this check on each available readback, including after shutdown.

```sh
python3 - "$reference" "$fetched" <<'PYVARS'
import sys
from virt.firmware.varstore.aws import AwsVarStore

local, actual = [AwsVarStore(path).get_varlist() for path in sys.argv[1:]]
fields = ("PK", "KEK", "db", "dbx")
if set(local) != set(fields):
    raise SystemExit("expected four reference databases")
for field in fields:
    if field not in actual or actual[field].data != local[field].data:
        raise SystemExit("unexpected firmware value for " + field)
toggle = actual.get("SecureBootEnable")
print("PK KEK db dbx values match, SecureBootEnable", toggle.data.hex() if toggle else "absent")
PYVARS
```

This compares only the four database values. Boot state can add extra
variables. A missing enable flag can occur in an early read. Neither a
flag nor matching database values establish enforcement or prove execution.

Keep the raw console private. Fetch the latest and buffered EC2
console output through the authenticated API, including while the
instance is running. Retain each response separately. Save one complete
decoded serial stream as `$D/console` for the verifier below. Do not
concatenate snapshots or remove lines. If the client has already decoded
the API's base64 transport, use its output directly. After writing its
frame PID 1 allows 50 seconds for capture. Check that the instance
subsequently stops. Bind `INSTANCE` to the
actual launch response. The verifier consumes a challenge only once
in a persistent directory under operator control.

Before consuming the fresh challenge, check three modified inputs
against the same authentic console data. Use validly formatted changes.
The following verifier-side check stops on the first unexpected result.

```sh
mkdir -p "$D/seen"
python3 - "$D" "$INSTANCE" <<'PYBOOT'
from pathlib import Path
import json
import secrets
import subprocess
import sys

d, instance = Path(sys.argv[1]), sys.argv[2]
pins = d / "local/uki/pcrs.json"
nonce = d / "nonce"
wrong = json.loads(pins.read_text())
wrong["PCR7"] = (b"X" * 48).hex()
(d / "other-pcrs").write_text(json.dumps(wrong, indent=2, sort_keys=True) + "\n")
(d / "other-nonce").write_bytes(secrets.token_bytes(32))
other_id = instance[:-1] + ("1" if instance[-1] == "0" else "0")


def check(expected=None, machine=instance, policy=pins, challenge=nonce):
    p = subprocess.run([
        d / "checkboot", "-console", d / "console", "-instance", machine,
        "-nonce", challenge, "-pcrs", policy, "-elf", d / "guest.elf", "-ledger", d / "seen",
    ], text=True, capture_output=True)
    if expected is None:
        p.check_returncode()
        print(p.stdout.strip())
    elif p.returncode != 1 or p.stderr.strip() != expected:
        raise SystemExit("unexpected control result")
    else:
        print(expected)


check("PCR mismatch", policy=d / "other-pcrs")
check("attestation binding mismatch", challenge=d / "other-nonce")
check("attestation binding mismatch", machine=other_id)
check()
check("challenge already used")
PYBOOT
```

Confirm the instance state independently. A second fresh boot from `refused.raw`
uses the same firmware databases. Require a specific disk denial across
a bounded observation window with no evidence of launcher execution.
Silence or an unrelated boot device failure is inconclusive.

Terminate instances even on failure. Deregister private images and remove
snapshots, leftover volumes, interfaces, groups, temporary access keys
and any provisioning stacks. Check the region twice by tags and resource
IDs. A tag query missed a snapshot in one trial. Require direct checks
of every recorded ID and its owner, including storage and stacks, before
declaring cleanup. Guest shutdown alone does not establish teardown.

## Separate UEFI load diagnostic

Keep the two original UKIs, `uefi.aws` and `variables.fd` together.
In the same disposable Debian 13 ARM64 builder, add `gcc` and `gnu-efi`
and run these commands from the directory containing `image/` and `uki/`.

```sh
bash image/load-check.sh uki load
bash image/firmware.sh load/variables.fd load/probe.raw load-check > load.log 2>&1
python3 -B image/check_load.py load.log
```

Check the two UKI digests against the direct boot records. The diagnostic
does not start them. The EFI application has its own image hash enrolled
only in this disposable profile. Never import this database onto a host.
The linker's RWX warning concerns an intermediate ELF file. The builder
checks the final PE for writable executable sections, a contiguous layout
and agreement with the EFI image digest before enrollment.

Calibrate a failure with the approved UKI in both slots on a local copy.
Require `AURORA-LOAD FAILED` and rejection by the reader.

```sh
cp --sparse=always load/probe.raw load/same.raw
mcopy -o -i load/same.raw@@1048576 uki/BOOTAA64.EFI ::/EFI/BOOT/OTHER.EFI
bash image/firmware.sh load/variables.fd load/same.raw load-check > same.log 2>&1
grep -F 'AURORA-LOAD FAILED' same.log
if python3 -B image/check_load.py same.log; then exit 1; fi
```

For an independent EC2 trial, use the same transfer, verification and
teardown rules as for the signed disk. Register `load/probe.raw` with
`load/uefi.aws`. Check the actual UEFI databases, read the console with
`check_load.py` and confirm EC2 reaches stopped. No token or guest launch
belongs in this test. Its [evidence boundary](../../docs/NITRO-LAUNCH.md#separate-firmware-diagnostic)
is distinct from both direct boot tests.
