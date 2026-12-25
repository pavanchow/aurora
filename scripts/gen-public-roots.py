#!/usr/bin/env python3
"""Generate kernel/src/public_roots.rs from a PEM CA bundle.

This is intentionally dependency-free and offline. It keeps only anchors whose
Subject public-key algorithm Aurora's verifier can actually use: RSA PKCS#1
keys up to 4096 bits, uncompressed P-256 points, and Ed25519. It does not trust
or parse root self-signatures: path validation uses anchors as configuration.
An anchor with a constraint Aurora cannot project is skipped, not silently
trusted more broadly: CA basicConstraints and keyCertSign are required,
policyConstraints/nameConstraints/policyMappings/inhibitAnyPolicy/EKU are
rejected, unknown critical extensions are rejected, and certificatePolicies is
allowed only when it consists solely of anyPolicy.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import pathlib
import re
import sys

OID_RSA = bytes.fromhex("2a864886f70d010101")
OID_EC = bytes.fromhex("2a8648ce3d0201")
OID_P256 = bytes.fromhex("2a8648ce3d030107")
OID_P384 = bytes.fromhex("2b81040022")
OID_ED25519 = bytes.fromhex("2b6570")


def read_tlv(buf: bytes, i: int = 0):
    if i + 2 > len(buf):
        raise ValueError("short TLV")
    tag = buf[i]
    first = buf[i + 1]
    if first & 0x80 == 0:
        length, header = first, 2
    else:
        n = first & 0x7f
        if n == 0 or n > 4 or i + 2 + n > len(buf):
            raise ValueError("bad length")
        length = int.from_bytes(buf[i + 2 : i + 2 + n], "big")
        header = 2 + n
    start = i + header
    end = start + length
    if end > len(buf):
        raise ValueError("overrun")
    return tag, start, end, end


def seq_items(body: bytes):
    i = 0
    out = []
    while i < len(body):
        tag, s, e, nxt = read_tlv(body, i)
        out.append((tag, body[s:e]))
        i = nxt
    if i != len(body):
        raise ValueError("trailing")
    return out


def parse_anchor(pem_cert: str):
    b64 = "".join(line.strip() for line in pem_cert.splitlines() if not line.startswith("-----"))
    der = base64.b64decode(b64, validate=True)
    tag, bs, be, end = read_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("not a certificate")
    # Certificate ::= SEQUENCE { tbs, signatureAlgorithm, signatureValue }
    items = seq_items(der[bs:be])
    if len(items) != 3 or items[0][0] != 0x30:
        raise ValueError("bad certificate shape")
    tbs = items[0][1]
    fields = seq_items(tbs)
    i = 0
    if fields and fields[0][0] == 0xA0:
        i = 1
    # serial, signature, issuer, validity, subject, spki
    if len(fields) < i + 6 or fields[i + 4][0] != 0x30 or fields[i + 5][0] != 0x30:
        raise ValueError("bad tbs shape")
    subject_raw = fields[i + 4][1]  # need the full TLV including header, rebuilt below
    # Rather than reconstruct a variable-length header by arithmetic, walk from
    # the start using offsets. This is straightforward and exact.
    j = 0
    for idx, (tag, _content) in enumerate(fields):
        _tag, start, end, nxt = read_tlv(tbs, j)
        raw = tbs[j:nxt]
        if idx == i + 4:
            subject_raw = raw
        if idx == i + 5:
            spki_raw = raw
        j = nxt
    # strip outer sequence
    tag, sb, sbe, send = read_tlv(spki_raw, 0)
    spki_seq = seq_items(spki_raw[sb:sbe])
    if len(spki_seq) != 2 or spki_seq[0][0] != 0x30 or spki_seq[1][0] != 0x03:
        raise ValueError("bad spki")
    alg = seq_items(spki_seq[0][1])
    if not alg or alg[0][0] != 0x06:
        raise ValueError("bad spki alg")
    alg_oid = alg[0][1]
    bits = spki_seq[1][1]
    if not bits or bits[0] != 0:
        raise ValueError("bad bit string")
    spki_key = bits[1:]
    if alg_oid == OID_RSA:
        # Reject keys above the verifier's 512-byte fixed buffer (4096-bit RSA).
        if len(spki_key) > 0:
            try:
                rtag, rb, re, rend = read_tlv(spki_key, 0)
                ritems = seq_items(spki_key[rb:re])
                modulus = ritems[0][1].lstrip(b"\x00")
                if len(modulus) > 512:
                    return None, "rsa>4096"
            except Exception:
                return None, "bad-rsa"
        kind = "Rsa"
    elif alg_oid == OID_EC:
        if len(alg) < 2 or alg[1][0] != 0x06 or spki_key[:1] != b"\x04":
            return None, "ec-bad-shape"
        if alg[1][1] == OID_P256 and len(spki_key) == 65:
            kind = "EcP256"
        elif alg[1][1] == OID_P384 and len(spki_key) == 97:
            kind = "EcP384"
        else:
            return None, "ec-unsupported-curve"
    elif alg_oid == OID_ED25519:
        if len(spki_key) != 32:
            return None, "bad-ed25519"
        kind = "Ed25519"
    else:
        return None, "unsupported-spki"
    path_len, reason = anchor_path_len(der)
    if reason is not None:
        return None, reason
    return (subject_raw, kind, spki_key, path_len), None


OID_BASIC_CONSTRAINTS = bytes.fromhex("551d13")


OID_BASIC_CONSTRAINTS = bytes.fromhex("551d13")
OID_KEY_USAGE = bytes.fromhex("551d0f")
OID_EXT_KEY_USAGE = bytes.fromhex("551d25")
OID_CERT_POLICIES = bytes.fromhex("551d20")
OID_NAME_CONSTRAINTS = bytes.fromhex("551d1e")
OID_POLICY_CONSTRAINTS = bytes.fromhex("551d24")
OID_POLICY_MAPPINGS = bytes.fromhex("551d21")
OID_INHIBIT_ANY_POLICY = bytes.fromhex("551d36")
OID_SUBJECT_KEY_ID = bytes.fromhex("551d0e")
OID_AUTHORITY_KEY_ID = bytes.fromhex("551d23")
OID_CRL_DISTRIBUTION_POINTS = bytes.fromhex("551d1f")
OID_SUBJECT_ALT_NAME = bytes.fromhex("551d11")
OID_ANY_POLICY = bytes.fromhex("551d2000")

ANCHOR_UNSUPPORTED = {
    OID_NAME_CONSTRAINTS: "anchor-name-constraints",
    OID_POLICY_CONSTRAINTS: "anchor-policy-constraints",
    OID_POLICY_MAPPINGS: "anchor-policy-mappings",
    OID_INHIBIT_ANY_POLICY: "anchor-inhibit-any-policy",
    OID_EXT_KEY_USAGE: "anchor-extended-key-usage",
}
ANCHOR_METADATA = {
    OID_SUBJECT_KEY_ID,
    OID_AUTHORITY_KEY_ID,
    OID_CRL_DISTRIBUTION_POINTS,
    OID_SUBJECT_ALT_NAME,
}


def parse_extension(ext_content: bytes):
    parts = seq_items(ext_content)
    if not parts or parts[0][0] != 0x06:
        raise ValueError("bad extension oid")
    critical = False
    value = None
    for tag, content in parts[1:]:
        if tag == 0x01:
            critical = content != b"\x00"
        elif tag == 0x04:
            value = content
    return parts[0][1], critical, value


def key_usage_key_cert_sign(value: bytes) -> bool:
    tag, start, end, after = read_tlv(value, 0)
    if tag != 0x03 or after != len(value) or end <= start:
        raise ValueError("bad keyUsage")
    bits = value[start + 1 : end]
    return bool(bits and bits[0] & 0x04)


def certificate_policies_are_only_any_policy(value: bytes) -> bool:
    tag, start, end, after = read_tlv(value, 0)
    if tag != 0x30 or after != len(value):
        raise ValueError("bad certificatePolicies")
    policies = seq_items(value[start:end])
    if not policies:
        raise ValueError("empty certificatePolicies")
    for tag, policy in policies:
        if tag != 0x30:
            raise ValueError("bad policy info")
        parts = seq_items(policy)
        if not parts or parts[0][0] != 0x06:
            raise ValueError("bad policy oid")
        if parts[0][1] != OID_ANY_POLICY:
            return False
    return True


def anchor_path_len(der: bytes):
    """Return (pathLenConstraint, skip-reason).

    The returned path length is only used when it comes from a CA anchor.
    Anchors carrying a binding constraint that is not projected into
    `TrustedRoot` are skipped with a reason; treating them as unconstrained
    would over-trust the anchor.
    """
    tag, bs, be, end = read_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("not a certificate")
    items = seq_items(der[bs:be])
    if len(items) != 3:
        raise ValueError("bad certificate shape")
    tbs_fields = seq_items(items[0][1])
    i = 1 if tbs_fields and tbs_fields[0][0] == 0xA0 else 0
    saw_basic = False
    ca = False
    path_len = None
    seen = set()
    for t, content in tbs_fields[i + 6 :]:
        if t != 0xA3:  # extensions [3] EXPLICIT
            continue
        etag, es, ee, eend = read_tlv(content, 0)
        if etag != 0x30 or eend != len(content):
            raise ValueError("bad extensions")
        for x, ext_content in seq_items(content[es:ee]):
            if x != 0x30:
                raise ValueError("bad extension")
            oid, critical, val = parse_extension(ext_content)
            if oid in seen:
                raise ValueError("duplicate anchor extension")
            seen.add(oid)
            if oid == OID_BASIC_CONSTRAINTS:
                if val is None:
                    raise ValueError("basicConstraints has no value")
                vtag, vs, ve, vend = read_tlv(val, 0)
                if vtag != 0x30 or vend != len(val):
                    raise ValueError("bad basicConstraints")
                saw_basic = True
                for bt, bc in seq_items(val[vs:ve]):
                    if bt == 0x01:
                        ca = bc != b"\x00"
                    elif bt == 0x02:
                        if not ca or len(bc) > 2 or (bc and bc[0] & 0x80):
                            raise ValueError("bad pathLen")
                        path_len = int.from_bytes(bc, "big")
            elif oid == OID_KEY_USAGE:
                if val is None:
                    raise ValueError("keyUsage has no value")
                if not key_usage_key_cert_sign(val):
                    return None, "anchor-key-usage-no-keycertsign"
            elif oid == OID_CERT_POLICIES:
                if val is None:
                    raise ValueError("certificatePolicies has no value")
                if not certificate_policies_are_only_any_policy(val):
                    return None, "anchor-specific-certificate-policies"
            elif oid in ANCHOR_UNSUPPORTED:
                return None, ANCHOR_UNSUPPORTED[oid]
            elif critical and oid not in ANCHOR_METADATA:
                return None, "anchor-unknown-critical-extension"
    if not saw_basic or not ca:
        return None, "anchor-not-ca"
    return path_len, None

def byte_array(data: bytes, indent: str = "            ") -> str:
    lines = []
    for i in range(0, len(data), 16):
        lines.append(indent + ", ".join(f"0x{b:02x}" for b in data[i : i + 16]) + ",")
    return "\n".join(lines)


def main() -> int:
    if len(sys.argv) not in (2, 3):
        print("usage: gen-public-roots.py <cacert.pem> [output.rs]", file=sys.stderr)
        return 2
    source = pathlib.Path(sys.argv[1])
    out = pathlib.Path(sys.argv[2]) if len(sys.argv) == 3 else pathlib.Path(__file__).resolve().parents[1] / "kernel/src/public_roots.rs"
    raw = source.read_bytes()
    pem = raw.decode("utf-8", errors="ignore")
    certs = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem, re.S)
    anchors = {}
    skipped = {}
    for c in certs:
        try:
            parsed, reason = parse_anchor(c)
        except Exception as exc:
            skipped[str(exc)] = skipped.get(str(exc), 0) + 1
            continue
        if parsed is None:
            skipped[reason] = skipped.get(reason, 0) + 1
            continue
        subject, kind, key, path_len = parsed
        dedupe = hashlib.sha256(subject + b"|" + key).digest()
        if dedupe in anchors:
            # Prefer the stricter constraint when the bundle has two
            # certificates for the same key with different pathLen values.
            old = anchors[dedupe]
            if path_len is None or (old[3] is not None and path_len > old[3]):
                continue
        anchors[dedupe] = (subject, kind, key, path_len)
    ordered = sorted(anchors.values(), key=lambda x: (x[0], x[2]))
    out.parent.mkdir(parents=True, exist_ok=True)
    source_hash = hashlib.sha256(raw).hexdigest()
    lines = [
        "// @generated by scripts/gen-public-roots.py; do not edit by hand.",
        f"// Source: Mozilla CA bundle from https://curl.se/ca/cacert.pem",
        f"// Source SHA-256: {source_hash}",
        f"// Generated: {datetime.datetime.now(datetime.timezone.utc).date().isoformat()} UTC",
        f"// Kept {len(ordered)} of {len(certs)} PEM certificates; skips: {skipped}",
        "//",
        "// Anchors are configuration, not path inputs: their self-signatures are not checked.",
        "// Subject, SubjectPublicKeyInfo and trust-anchor pathLenConstraint are",
        "// stored. Anchors with a constraint that is not projected here (name,",
        "// policy, EKU, non-CA, missing keyCertSign, unknown critical) are skipped.",
        "",
        "use crate::trust_store::TrustedRoot;",
        "use crate::x509::SpkiAlg;",
        "",
        "pub static ROOTS: &[TrustedRoot] = &[",
    ]
    for subject, kind, key, path_len in ordered:
        lines.extend(
            [
                "    TrustedRoot {",
                "        subject: &[",
                byte_array(subject),
                "        ],",
                f"        spki_alg: SpkiAlg::{kind},",
                "        key: &[",
                byte_array(key),
                "        ],",
                f"        path_len: {('None' if path_len is None else f'Some({path_len})')},",
                "    },",
            ]
        )
    lines += ["];", ""]
    out.write_text("\n".join(lines))
    print(f"wrote {out}: {len(ordered)} anchors from {len(certs)} certs; skipped={skipped}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
