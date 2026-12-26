"""Compare Aurora against the pinned FIPS 203 vectors and local OpenSSL."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
OPENSSL = os.environ.get("OPENSSL", "openssl")
DIGESTS = {
    "keyGen": "1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713",
    "encapDecap": "42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055",
}


def groups(base, mode):
    data = (base / f"ML-KEM-{mode}-FIPS203" / "internalProjection.json").read_bytes()
    if hashlib.sha256(data).hexdigest() != DIGESTS[mode]:
        raise SystemExit(f"{mode} input differs from pinned NIST data")
    return {g["tgId"]: g["tests"] for g in json.loads(data)["testGroups"]
            if g["parameterSet"] == "ML-KEM-768"}


def fields(test, *names):
    return b"".join(bytes.fromhex(test[name]) for name in names)


def verify(base, work):
    def kem(data, expected=True):
        out = subprocess.check_output([work / "driver"], input=data)
        assert out[0] == expected, "wrong operation status"
        return out[1:]

    def openssl(*args):
        return subprocess.check_output([OPENSSL, *args], cwd=work)

    pairs = groups(base, "keyGen")[2]
    cases = groups(base, "encapDecap")
    assert [len(pairs), *(len(cases[i]) for i in (2, 5, 9, 10))] == [25, 25, 10, 10, 10]
    subprocess.run(["rustc", "--edition=2021", "-O", HERE / "driver.rs",
                    "-o", work / "driver"], check=True)
    for t in pairs:
        assert kem(fields(t, "d", "z")) == fields(t, "ek", "dk"), t["tcId"]
    for t in cases[2]:
        assert kem(fields(t, "ek", "m")) == fields(t, "c", "k"), t["tcId"]
    for t in cases[5]:
        assert kem(fields(t, "dk", "c")) == fields(t, "k"), t["tcId"]
    for t in cases[9]:
        kem(fields(t, "dk") + bytes(1088), t["testPassed"])
    for t in cases[10]:
        kem(fields(t, "ek") + bytes(32), t["testPassed"])
    print("ACVP ML-KEM-768: 25 keygen, 25 encapsulation, 10 decapsulation, 20 key checks")

    print(openssl("version").decode().strip())
    for i, (t, enc) in enumerate(zip(pairs, cases[2])):
        seed, ek, dk = fields(t, "d", "z"), fields(t, "ek"), fields(t, "dk")
        openssl("genpkey", "-algorithm", "ML-KEM-768", "-pkeyopt",
                "hexseed:" + seed.hex(), "-out", "pair.pem")
        pub = openssl("pkey", "-in", "pair.pem", "-pubout", "-outform", "DER")
        assert pub[-1184:] == ek
        m = fields(enc, "m")
        encaps = ["pkeyutl", "-encap", "-inkey", "pair.pem", "-secret", "ss"]
        c = openssl(*encaps, "-pkeyopt", "hexikme:" + m.hex())
        ss = (work / "ss").read_bytes()
        aurora = kem(ek + m)
        assert aurora == c + ss
        (work / "ct").write_bytes(aurora[:1088])
        decaps = ["pkeyutl", "-decap", "-inkey", "pair.pem", "-in", "ct"]
        assert openssl(*decaps) == ss
        ct = bytearray(openssl(*encaps))
        assert kem(dk + ct) == (work / "ss").read_bytes()
        ct[i * 1087 // 24] ^= 1 << (i % 8)
        (work / "ct").write_bytes(ct)
        assert kem(dk + ct) == openssl(*decaps) == hashlib.shake_256(seed[32:] + ct).digest(32)
    print("OpenSSL: 25 seeded exchanges, 25 random ciphertexts, 25 implicit rejections")


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) != 2:
        raise SystemExit("usage: python3 verify.py /path/to/ACVP-Server/gen-val/json-files")
    with TemporaryDirectory() as tmp:
        verify(Path(sys.argv[1]), Path(tmp))
