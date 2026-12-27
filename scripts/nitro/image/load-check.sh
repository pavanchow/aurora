#!/usr/bin/env bash
# Create a separate firmware diagnostic on the disposable Debian ARM64 builder.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
source_dir=$(realpath "$1")
test "$(uname -m)" = aarch64
mkdir "$2"
cd "$2"
gcc -Wall -Wextra -Werror -O2 -fpic -fshort-wchar -ffreestanding -fno-stack-protector \
    -fno-strict-aliasing -mgeneral-regs-only -I/usr/include/efi -I/usr/include/efi/aarch64 \
    -c "$here/load-check.c" -o check.o
ld -nostdlib -z nocombreloc -T /usr/lib/elf_aarch64_efi.lds -shared -Bsymbolic \
    /usr/lib/crt0-efi-aarch64.o check.o /usr/lib/libefi.a /usr/lib/libgnuefi.a -o check.so
objcopy -j .text -j .data -j .rodata -j .dynamic -j .rel -j .rela -j .reloc \
    --strip-all --target=efi-app-aarch64 check.so load.efi
hash-to-efi-sig-list load.efi load.esl
python3 - "$source_dir" <<'PY'
from pathlib import Path
import hashlib
import sys
import uuid
import pefile
from virt.firmware.varstore.aws import AwsVarStore
from virt.firmware.varstore.edk2 import Edk2VarStore

source = Path(sys.argv[1])
with pefile.PE("load.efi", fast_load=True) as pe:
    if any(s.IMAGE_SCN_MEM_EXECUTE and s.IMAGE_SCN_MEM_WRITE for s in pe.sections):
        raise ValueError("writable executable PE section")
    raw = Path("load.efi").read_bytes()
    opt = pe.OPTIONAL_HEADER
    offset = opt.SizeOfHeaders
    for section in pe.sections:
        if section.PointerToRawData != offset:
            raise ValueError("unexpected gap in probe")
        offset += section.SizeOfRawData
    if offset != len(raw) or opt.DATA_DIRECTORY[4].Size:
        raise ValueError("unexpected probe overlay")
    checksum = opt.get_field_absolute_offset("CheckSum")
    cert = opt.DATA_DIRECTORY[4].get_file_offset()
    digest = hashlib.sha256(raw[:checksum] + raw[checksum+4:cert] + raw[cert+8:]).digest()
entry = Path("load.esl").read_bytes()
if len(entry) != 76 or str(uuid.UUID(bytes_le=entry[:16])) != "c1c41626-504c-4092-aca9-41f936934328" or entry[44:] != digest:
    raise ValueError("expected a single EFI SHA256 signature list")
base = AwsVarStore(str(source / "uefi.aws")).get_varlist()
firmware = Edk2VarStore(str(source / "variables.fd"))
variables = firmware.get_varlist()
variables.add_hash("db", str(uuid.UUID(bytes_le=entry[28:44])), entry[44:].hex())
firmware.write_varstore("variables.fd", variables)
fields = ("PK", "KEK", "db", "dbx")
AwsVarStore.write_varstore("uefi.aws", {k: variables[k] for k in fields})
local = Edk2VarStore("variables.fd").get_varlist()
cloud = AwsVarStore("uefi.aws").get_varlist()
if set(cloud) != set(fields):
    raise ValueError("unexpected firmware changes")
for k in fields:
    expected = base[k].data + (entry if k == "db" else b"")
    if local[k].data != expected or cloud[k].data != expected:
        raise ValueError("unexpected firmware database")
PY
bash "$here/disk.sh" load.efi stage.raw > stage.log
for pair in BOOTAA64.EFI:GOOD.EFI other.efi:OTHER.EFI; do
    input="$source_dir/${pair%:*}"
    path="::/EFI/BOOT/${pair#*:}"
    mcopy -i stage.raw@@1048576 "$input" "$path"
    mcopy -i stage.raw@@1048576 "$path" readback
    cmp "$input" readback
    rm readback
done
mv stage.raw probe.raw
sha256sum "$source_dir/BOOTAA64.EFI" "$source_dir/other.efi" load.efi uefi.aws probe.raw
