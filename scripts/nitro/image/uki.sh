#!/usr/bin/env bash
# Input order: extracted AL2023 packages, TPM initrd directory, new private directory.
set -euo pipefail
umask 077
src=$(realpath "$1")
linux=$(realpath "$2")
mkdir "$3"
cd "$3"
guid=$(uuidgen)
keys=$(mktemp -d)
trap 'rm -rf "$keys"' EXIT
for key in PK KEK db untrusted; do
    openssl req -newkey rsa:2048 -nodes -new -x509 -days 5 -sha256 -subj "/CN=Aurora bench $key/" \
        -keyout "$keys/$key.key" -out "$key.crt" 2> "$keys/openssl.log"
    cert-to-efi-sig-list -g "$guid" "$key.crt" "$key.esl"
done
virt-fw-vars -i /usr/share/AAVMF/AAVMF_VARS.fd --set-pk "$guid" PK.crt \
    --add-kek "$guid" KEK.crt --add-db "$guid" db.crt --no-microsoft --microsoft-kek none \
    --sb -o variables.fd --output-aws all.aws
python3 - <<'PY'
from pathlib import Path
from virt.firmware.varstore.aws import AwsVarStore
from virt.firmware.varstore.edk2 import Edk2VarStore
fw = Edk2VarStore("variables.fd").get_varlist()
variables = AwsVarStore("all.aws").get_varlist()
for name in ("PK", "KEK", "db", "dbx"):
    if fw[name].data != variables[name].data:
        raise ValueError("inconsistent firmware databases")
    if name == "dbx":
        Path("dbx.esl").write_bytes(variables[name].data)
    if variables[name].data != Path(name + ".esl").read_bytes():
        raise ValueError("unexpected trust anchor")
# EC2 infers enforcement from the databases. Keep QEMU toggles local.
selected = {n: variables[n] for n in ("PK", "KEK", "db", "dbx")}
AwsVarStore.write_varstore("uefi.aws", selected)
readback = AwsVarStore("uefi.aws").get_varlist()
if set(readback) != set(selected) or any(readback[k].data != v.data for k,v in selected.items()):
    raise ValueError("bad AWS variable store")
PY
printf 'NAME="Amazon Linux"\nVERSION="2023"\nID=amzn\nVERSION_ID=2023\nPRETTY_NAME="Aurora supervised launch bench"\n' > os-release
ukify build --linux="$linux/vmlinuz" --initrd="$linux/initrd" \
    --cmdline='panic=1 quiet console=ttyS0,115200n8 console=ttyAMA0,115200n8' \
    --os-release=@os-release --uname="$(basename "$src"/lib/modules/*)" \
    --stub="$src/usr/lib/systemd/boot/efi/linuxaa64.efi.stub" --output=unsigned.efi
sbsign --key "$keys/db.key" --cert db.crt --output BOOTAA64.EFI unsigned.efi
sbsign --key "$keys/untrusted.key" --cert untrusted.crt --output other.efi unsigned.efi
sbverify --cert db.crt BOOTAA64.EFI
sbverify --cert untrusted.crt other.efi
if sbverify --cert db.crt other.efi > refusal.txt 2>&1; then exit 1; fi
grep -Fx 'Signature verification failed' refusal.txt
python3 - "$linux" <<'PY'
import sys
from pathlib import Path
import pefile

source = Path(sys.argv[1])
inputs = {
    b".linux": (source / "vmlinuz").read_bytes(),
    b".initrd": (source / "initrd").read_bytes(),
    b".cmdline": b"panic=1 quiet console=ttyS0,115200n8 console=ttyAMA0,115200n8",
    b".osrel": Path("os-release").read_bytes(),
}
for name in ("BOOTAA64.EFI", "other.efi"):
    with pefile.PE(name, fast_load=True) as pe:
        for key, expected in inputs.items():
            fields = [s.get_data(length=s.Misc_VirtualSize)
                      for s in pe.sections if s.Name.rstrip(b"\0") == key]
            if fields != [expected]:
                raise ValueError(f"unexpected {key!r} in {name}")
PY
"$src/usr/bin/nitro-tpm-pcr-compute" --image BOOTAA64.EFI \
    --PK PK.esl --KEK KEK.esl --db db.esl --dbx dbx.esl | tee predicted.txt
sha256sum BOOTAA64.EFI other.efi uefi.aws
python3 - <<'PY'
import json
from pathlib import Path
m = json.loads(Path("predicted.txt").read_text())["Measurements"]
if m.pop("HashAlgorithm") != "SHA384" or set(m) != {"PCR4", "PCR7", "PCR12"}:
    raise ValueError("unexpected PCR set")
if m["PCR12"] != "0" * 96 or any(len(bytes.fromhex(m[n])) != 48 or int(m[n],16) == 0 for n in ("PCR4", "PCR7")):
    raise ValueError("unexpected UKI measurements")
Path("pcrs.json").write_text(json.dumps(m, indent=2, sort_keys=True) + "\n")
PY
