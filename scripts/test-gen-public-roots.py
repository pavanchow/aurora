#!/usr/bin/env python3
"""Policy regressions for scripts/gen-public-roots.py (uses the local openssl)."""
from __future__ import annotations

import importlib.util
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load_generator():
    spec = importlib.util.spec_from_file_location("gen_public_roots", ROOT / "scripts/gen-public-roots.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def make_cert(extra=(), bc="critical,CA:TRUE", ku="critical,keyCertSign,cRLSign"):
    addext = []
    if bc is not None:
        addext += ["-addext", "basicConstraints=" + bc]
    if ku is not None:
        addext += ["-addext", "keyUsage=" + ku]
    for value in extra:
        addext += ["-addext", value]
    with tempfile.TemporaryDirectory() as d:
        out = pathlib.Path(d) / "anchor.pem"
        key = pathlib.Path(d) / "anchor.key"
        cmd = [
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", str(key), "-out", str(out), "-days", "2",
            "-subj", "/CN=Aurora Anchor Policy Test", *addext,
        ]
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return out.read_text()


def main() -> int:
    if shutil.which("openssl") is None:
        print("openssl is required", file=sys.stderr)
        return 2
    gen = load_generator()
    parsed, reason = gen.parse_anchor(make_cert())
    assert parsed is not None and reason is None, (parsed, reason)
    assert parsed[3] is None
    parsed, reason = gen.parse_anchor(make_cert(bc="critical,CA:TRUE,pathlen:0"))
    assert parsed is not None and parsed[3] == 0, (parsed, reason)
    parsed, reason = gen.parse_anchor(make_cert(extra=["certificatePolicies=critical,anyPolicy"]))
    assert parsed is not None and reason is None, (parsed, reason)

    rejected = {
        "nameConstraints=critical,permitted;DNS:.example.test": "anchor-name-constraints",
        "policyConstraints=critical,requireExplicitPolicy:0": "anchor-policy-constraints",
        "inhibitAnyPolicy=critical,1": "anchor-inhibit-any-policy",
        "policyMappings=critical,1.2.3.4:1.2.3.5": "anchor-policy-mappings",
        "extendedKeyUsage=serverAuth": "anchor-extended-key-usage",
        "1.2.3.4=critical,DER:05:00": "anchor-unknown-critical-extension",
        "certificatePolicies=1.2.3.4": "anchor-specific-certificate-policies",
    }
    for ext, want in rejected.items():
        parsed, reason = gen.parse_anchor(make_cert(extra=[ext]))
        assert parsed is None and reason == want, (ext, parsed, reason)
    parsed, reason = gen.parse_anchor(make_cert(ku="critical,digitalSignature"))
    assert parsed is None and reason == "anchor-key-usage-no-keycertsign", (parsed, reason)
    parsed, reason = gen.parse_anchor(make_cert(bc="critical,CA:FALSE"))
    assert parsed is None and reason == "anchor-not-ca", (parsed, reason)
    print("trust-anchor generator policy: all cases passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
