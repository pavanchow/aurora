"""Check the ordered status report from the test-only EFI application."""
from pathlib import Path
import re
import sys


def check(data):
    if len(data) > 256 * 1024:
        raise ValueError("oversized serial capture")
    data = re.sub(rb"\x1b\[[0-9;?=>]*[A-Za-z]", b"", data)
    if any(word in data for word in (b"AURORA-BOOT", b"UKI ", b"session stopped:")):
        raise ValueError("unexpected launcher output")
    report = [line for line in data.splitlines() if b"AURORA-LOAD" in line]
    good = rb"AURORA-LOAD \EFI\BOOT\GOOD.EFI 0 handle=1"
    for code, name in ((b"800000000000000F handle=0", "EFI_ACCESS_DENIED"),
                       (b"800000000000001A handle=1", "EFI_SECURITY_VIOLATION")):
        other = rb"AURORA-LOAD \EFI\BOOT\OTHER.EFI " + code
        if report == [b"AURORA-LOAD SecureBoot=1 SetupMode=0", good, other, good, b"AURORA-LOAD END"]:
            return name
    raise ValueError("missing or unexpected LoadImage report")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("expected one console capture")
    print(check(Path(sys.argv[1]).read_bytes()))
