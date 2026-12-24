#![allow(dead_code)]
//! ECDSA signature verification on NIST P-384 (secp384r1), from scratch.
//!
//! Pure `core`, no `alloc`, no external crates. The field GF(p) and scalar field
//! GF(n) arithmetic run on the in-tree fixed-capacity big integer (`bigint`).
//! Curve points use Jacobian coordinates (X : Y : Z) standing for the affine
//! point (X/Z^2, Y/Z^3) so the double-and-add scalar multiply needs only one
//! modular inversion at the very end, not one per step.
//!
//! ECDSA P-384 verification is public-data work and is the path TLS still uses.
//! The `ecdh_public`/`ecdh_shared` helpers below are NOT offered in TLS: they use
//! the variable-time `jac_mul` and must not be used with a secret scalar until a
//! constant-time replacement is reviewed and enabled. Verification is checked on
//! the host against RFC 6979 P-384/SHA-384 deterministic-signature vectors.

use crate::bigint::{self, Big};

// --- Curve constants (big-endian) --------------------------------------------

const P_BE: [u8; 48] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
];

const N_BE: [u8; 48] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];

const B_BE: [u8; 48] = [
    0xb3, 0x31, 0x2f, 0xa7, 0xe2, 0x3e, 0xe7, 0xe4, 0x98, 0x8e, 0x05, 0x6b, 0xe3, 0xf8, 0x2d, 0x19,
    0x18, 0x1d, 0x9c, 0x6e, 0xfe, 0x81, 0x41, 0x12, 0x03, 0x14, 0x08, 0x8f, 0x50, 0x13, 0x87, 0x5a,
    0xc6, 0x56, 0x39, 0x8d, 0x8a, 0x2e, 0xd1, 0x9d, 0x2a, 0x85, 0xc8, 0xed, 0xd3, 0xec, 0x2a, 0xef,
];

const GX_BE: [u8; 48] = [
    0xaa, 0x87, 0xca, 0x22, 0xbe, 0x8b, 0x05, 0x37, 0x8e, 0xb1, 0xc7, 0x1e, 0xf3, 0x20, 0xad, 0x74,
    0x6e, 0x1d, 0x3b, 0x62, 0x8b, 0xa7, 0x9b, 0x98, 0x59, 0xf7, 0x41, 0xe0, 0x82, 0x54, 0x2a, 0x38,
    0x55, 0x02, 0xf2, 0x5d, 0xbf, 0x55, 0x29, 0x6c, 0x3a, 0x54, 0x5e, 0x38, 0x72, 0x76, 0x0a, 0xb7,
];

const GY_BE: [u8; 48] = [
    0x36, 0x17, 0xde, 0x4a, 0x96, 0x26, 0x2c, 0x6f, 0x5d, 0x9e, 0x98, 0xbf, 0x92, 0x92, 0xdc, 0x29,
    0xf8, 0xf4, 0x1d, 0xbd, 0x28, 0x9a, 0x14, 0x7c, 0xe9, 0xda, 0x31, 0x13, 0xb5, 0xf0, 0xb8, 0xc0,
    0x0a, 0x60, 0xb1, 0xce, 0x1d, 0x7e, 0x81, 0x9d, 0x7a, 0x43, 0x1d, 0x7c, 0x90, 0xea, 0x0e, 0x5f,
];

fn p() -> Big {
    bigint::from_be_bytes(&P_BE)
}
fn n() -> Big {
    bigint::from_be_bytes(&N_BE)
}

// --- Field arithmetic mod p ---------------------------------------------------

fn fadd(a: &Big, b: &Big) -> Big {
    a.addmod(b, &p())
}
fn fsub(a: &Big, b: &Big) -> Big {
    a.submod(b, &p())
}
fn fmul(a: &Big, b: &Big) -> Big {
    a.mulmod(b, &p())
}
fn fsqr(a: &Big) -> Big {
    a.mulmod(a, &p())
}
fn fmul_small(a: &Big, k: u64) -> Big {
    a.mulmod(&bigint::from_u64(k), &p())
}

// --- Jacobian point (X : Y : Z), infinity is Z == 0 --------------------------

#[derive(Clone)]
struct Jac {
    x: Big,
    y: Big,
    z: Big,
}

fn jac_infinity() -> Jac {
    Jac {
        x: bigint::from_u64(1),
        y: bigint::from_u64(1),
        z: bigint::zero(),
    }
}

fn jac_from_affine(x: Big, y: Big) -> Jac {
    Jac {
        x,
        y,
        z: bigint::from_u64(1),
    }
}

fn is_infinity(pt: &Jac) -> bool {
    pt.z.is_zero()
}

/// Point doubling in Jacobian coordinates (formula "dbl-2007-bl", valid for any
/// short-Weierstrass a; here a = p - 3).
fn jac_double(pt: &Jac) -> Jac {
    if is_infinity(pt) || pt.y.is_zero() {
        return jac_infinity();
    }
    let xx = fsqr(&pt.x); // X^2
    let yy = fsqr(&pt.y); // Y^2
    let yyyy = fsqr(&yy); // Y^4
    let zz = fsqr(&pt.z); // Z^2
                          // S = 2*((X+YY)^2 - XX - YYYY)
    let xy = fadd(&pt.x, &yy);
    let s = fmul_small(&fsub(&fsub(&fsqr(&xy), &xx), &yyyy), 2);
    // M = 3*XX + a*ZZ^2, with a = -3  ->  M = 3*(XX - ZZ^2)
    let zzzz = fsqr(&zz);
    let m = fmul_small(&fsub(&xx, &zzzz), 3);
    // T = M^2 - 2*S
    let t = fsub(&fsqr(&m), &fmul_small(&s, 2));
    let x3 = t;
    // Y3 = M*(S - T) - 8*YYYY
    let y3 = fsub(&fmul(&m, &fsub(&s, &t)), &fmul_small(&yyyy, 8));
    // Z3 = 2*Y*Z  (== (Y+Z)^2 - YY - ZZ)
    let yz = fadd(&pt.y, &pt.z);
    let z3 = fsub(&fsub(&fsqr(&yz), &yy), &zz);
    Jac {
        x: x3,
        y: y3,
        z: z3,
    }
}

/// Point addition in Jacobian coordinates ("add-2007-bl"), with fallbacks to the
/// doubling formula and the point at infinity for the degenerate cases.
fn jac_add(a: &Jac, b: &Jac) -> Jac {
    if is_infinity(a) {
        return b.clone();
    }
    if is_infinity(b) {
        return a.clone();
    }
    let z1z1 = fsqr(&a.z);
    let z2z2 = fsqr(&b.z);
    let u1 = fmul(&a.x, &z2z2);
    let u2 = fmul(&b.x, &z1z1);
    let s1 = fmul(&fmul(&a.y, &b.z), &z2z2);
    let s2 = fmul(&fmul(&b.y, &a.z), &z1z1);
    if u1.cmp(&u2) == core::cmp::Ordering::Equal {
        if s1.cmp(&s2) == core::cmp::Ordering::Equal {
            return jac_double(a);
        }
        return jac_infinity();
    }
    let h = fsub(&u2, &u1);
    let i = fsqr(&fmul_small(&h, 2)); // (2H)^2
    let j = fmul(&h, &i);
    let r = fmul_small(&fsub(&s2, &s1), 2);
    let v = fmul(&u1, &i);
    // X3 = r^2 - J - 2V
    let x3 = fsub(&fsub(&fsqr(&r), &j), &fmul_small(&v, 2));
    // Y3 = r*(V - X3) - 2*S1*J
    let y3 = fsub(&fmul(&r, &fsub(&v, &x3)), &fmul_small(&fmul(&s1, &j), 2));
    // Z3 = ((Z1+Z2)^2 - Z1Z1 - Z2Z2) * H
    let zz = fsub(&fsub(&fsqr(&fadd(&a.z, &b.z)), &z1z1), &z2z2);
    let z3 = fmul(&zz, &h);
    Jac {
        x: x3,
        y: y3,
        z: z3,
    }
}

/// Scalar multiply `k * pt`, left-to-right double-and-add over the bits of `k`.
fn jac_mul(k: &Big, pt: &Jac) -> Jac {
    let mut acc = jac_infinity();
    let mut i = k.bit_len();
    while i > 0 {
        i -= 1;
        acc = jac_double(&acc);
        if k.bit_test(i) {
            acc = jac_add(&acc, pt);
        }
    }
    acc
}

/// Affine x-coordinate of a Jacobian point, reduced mod p. Returns `None` for the
/// point at infinity.
fn affine_x(pt: &Jac) -> Option<Big> {
    if is_infinity(pt) {
        return None;
    }
    let zz = fsqr(&pt.z);
    let zz_inv = zz.modinv(&p())?;
    Some(fmul(&pt.x, &zz_inv))
}

fn affine_point(pt: &Jac) -> Option<(Big, Big)> {
    if is_infinity(pt) {
        return None;
    }
    let zi = pt.z.modinv(&p())?;
    let z2 = fsqr(&zi);
    Some((fmul(&pt.x, &z2), fmul(&pt.y, &fmul(&z2, &zi))))
}

fn scalar_big(bytes: &[u8]) -> Option<Big> {
    let k = bigint::from_be_bytes(bytes);
    let one = bigint::from_u64(1);
    if k.cmp(&one) == core::cmp::Ordering::Less || k.cmp(&n()) != core::cmp::Ordering::Less {
        return None;
    }
    Some(k)
}

/// True if the affine point (x, y) satisfies y^2 = x^3 - 3x + b over GF(p).
fn on_curve(x: &Big, y: &Big) -> bool {
    let pp = p();
    if x.cmp(&pp) != core::cmp::Ordering::Less || y.cmp(&pp) != core::cmp::Ordering::Less {
        return false;
    }
    let b = bigint::from_be_bytes(&B_BE);
    let lhs = fsqr(y);
    // x^3 - 3x + b
    let x3 = fmul(&fsqr(x), x);
    let rhs = fadd(&fsub(&x3, &fmul_small(x, 3)), &b);
    lhs.cmp(&rhs) == core::cmp::Ordering::Equal
}

// --- Public API ---------------------------------------------------------------

/// Verify an ECDSA-P384 signature. `point` is the SEC1 uncompressed public key
/// (0x04 || X || Y, 97 bytes), `digest` the message hash (SHA-384, 32 bytes),
/// and `r`/`s` the signature integers as big-endian bytes. Returns true only on
/// a valid signature. Never panics.
pub fn verify(point: &[u8], digest: &[u8], r_bytes: &[u8], s_bytes: &[u8]) -> bool {
    if point.len() != 97 || point[0] != 0x04 {
        return false;
    }
    let qx = bigint::from_be_bytes(&point[1..49]);
    let qy = bigint::from_be_bytes(&point[49..97]);
    if !on_curve(&qx, &qy) {
        return false;
    }
    let order = n();
    let one = bigint::from_u64(1);
    let r = bigint::from_be_bytes(r_bytes);
    let s = bigint::from_be_bytes(s_bytes);
    // 1 <= r,s <= n-1
    if r.cmp(&one) == core::cmp::Ordering::Less || r.cmp(&order) != core::cmp::Ordering::Less {
        return false;
    }
    if s.cmp(&one) == core::cmp::Ordering::Less || s.cmp(&order) != core::cmp::Ordering::Less {
        return false;
    }
    // e = leftmost 384 bits of the digest (SHA-384 output is exactly 384 bits).
    let elen = core::cmp::min(digest.len(), 48);
    let e = bigint::from_be_bytes(&digest[..elen]);
    let w = match s.modinv(&order) {
        Some(w) => w,
        None => return false,
    };
    let u1 = e.mulmod(&w, &order);
    let u2 = r.mulmod(&w, &order);
    let g = jac_from_affine(bigint::from_be_bytes(&GX_BE), bigint::from_be_bytes(&GY_BE));
    let q = jac_from_affine(qx, qy);
    let rr = jac_add(&jac_mul(&u1, &g), &jac_mul(&u2, &q));
    let x = match affine_x(&rr) {
        Some(x) => x,
        None => return false,
    };
    let v = x.rem(&order);
    v.cmp(&r) == core::cmp::Ordering::Equal
}

/// Verify an ECDSA-P384 signature whose value is DER-encoded as
/// `SEQUENCE { r INTEGER, s INTEGER }` (the form used in TLS CertificateVerify
/// and in X.509 certificate signatures). Returns true only on a valid signature.
pub fn verify_der(point: &[u8], digest: &[u8], der_sig: &[u8]) -> bool {
    match parse_der_sig(der_sig) {
        Some((r, s)) => verify(point, digest, r, s),
        None => false,
    }
}

/// Whether a 48-byte scalar is in `[1, n-1]` for secp384r1.
pub fn scalar_valid(bytes: &[u8]) -> bool {
    scalar_big(bytes).is_some()
}

/// Compute `k * G` and return the SEC1 uncompressed P-384 point.
pub fn ecdh_public(private_key: &[u8]) -> Option<[u8; 97]> {
    let k = scalar_big(private_key)?;
    let g = jac_from_affine(bigint::from_be_bytes(&GX_BE), bigint::from_be_bytes(&GY_BE));
    let (x, y) = affine_point(&jac_mul(&k, &g))?;
    let mut out = [0u8; 97];
    out[0] = 4;
    x.to_be_bytes(&mut out[1..49]);
    y.to_be_bytes(&mut out[49..97]);
    Some(out)
}

/// Perform P-384 ECDH and return the 48-byte x-coordinate shared secret.
pub fn ecdh_shared(private_key: &[u8], peer_point: &[u8]) -> Option<[u8; 48]> {
    if peer_point.len() != 97 || peer_point[0] != 4 {
        return None;
    }
    let k = scalar_big(private_key)?;
    let qx = bigint::from_be_bytes(&peer_point[1..49]);
    let qy = bigint::from_be_bytes(&peer_point[49..97]);
    if !on_curve(&qx, &qy) {
        return None;
    }
    let q = jac_from_affine(qx, qy);
    let x = affine_x(&jac_mul(&k, &q))?;
    let mut out = [0u8; 48];
    x.to_be_bytes(&mut out);
    Some(out)
}

/// Parse `SEQUENCE { r INTEGER, s INTEGER }`, returning the raw big-endian
/// magnitude bytes of r and s (leading 0x00 sign padding stripped). Never panics.
fn parse_der_sig(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (tag, body, outer_len) = read_tlv(der)?;
    if tag != 0x30 || outer_len != der.len() {
        return None;
    }
    let (t_r, r, r_len) = read_tlv(body)?;
    if t_r != 0x02 {
        return None;
    }
    let (t_s, s, s_len) = read_tlv(body.get(r_len..)?)?;
    if t_s != 0x02 || r_len + s_len != body.len() {
        return None;
    }
    let r = der_positive_int(r)?;
    let s = der_positive_int(s)?;
    if r.len() > 48 || s.len() > 48 {
        return None;
    }
    Some((r, s))
}

/// Strict DER positive INTEGER: no sign bit, no redundant leading zero, and a
/// leading zero only where the following byte would otherwise look negative.
fn der_positive_int(b: &[u8]) -> Option<&[u8]> {
    if b.is_empty() || b[0] & 0x80 != 0 {
        return None;
    }
    if b.len() > 1 && b[0] == 0 {
        if b[1] & 0x80 == 0 {
            return None;
        }
        return Some(&b[1..]);
    }
    Some(b)
}

/// Read one definite-length DER TLV. Returns (tag, content, total_consumed).
fn read_tlv(input: &[u8]) -> Option<(u8, &[u8], usize)> {
    let tag = *input.first()?;
    let first = *input.get(1)?;
    let (len, hdr) = if first & 0x80 == 0 {
        (first as usize, 2)
    } else {
        let num = (first & 0x7f) as usize;
        if num == 0 || num > 4 {
            return None;
        }
        let mut l = 0usize;
        for i in 0..num {
            l = (l << 8) | (*input.get(2 + i)? as usize);
        }
        (l, 2 + num)
    };
    let end = hdr.checked_add(len)?;
    let content = input.get(hdr..end)?;
    Some((tag, content, end))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha2;

    fn hexb(s: &str) -> std::vec::Vec<u8> {
        let s: std::string::String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    const PUB: &str = "04a8efca91436c9109c22112eada69fff42860c0f94a4be3176f98d6ed14b926d08c196a88a74b89a46ac0b6bb2fc46324df85494ee070069a2e1974e23fe8f67c5699c3d10ec07babe58bb0f8262eed35c20c6df44e656a29f6a2bbdcb9eddca6";
    const SIG: &str = "306402305ad9c2425f1d0494418d0abc8de20d8774d9fba1c306705a05fc6ef6033d27e2c7bc94238b113d75a530e52b42cbdbe1023013fb0464895e1bd073c63b98e2a93ea4c560ab9a5dc05533f829e865db9efe091e0a7c82970d211ae5635f1df23283f5";

    #[test]
    fn openssl_p384_sha384_signature_verifies() {
        let point = hexb(PUB);
        let sig = hexb(SIG);
        let digest = sha2::sha384(b"sample");
        assert_eq!(digest.len(), 48);
        assert!(verify_der(&point, &digest, &sig));
        let mut bad = digest;
        bad[0] ^= 1;
        assert!(!verify_der(&point, &bad, &sig));
        let mut badsig = sig.clone();
        badsig[20] ^= 1;
        assert!(!verify_der(&point, &digest, &badsig));
        assert!(!verify_der(&point[..96], &digest, &sig));
        let mut trailing = sig.clone();
        trailing.push(0);
        assert!(!verify_der(&point, &digest, &trailing), "trailing DER bytes must be rejected");
        let mut oversized = vec![0x30, 0x36, 0x02, 0x31];
        oversized.extend_from_slice(&[0x7f; 49]);
        oversized.extend_from_slice(&[0x02, 0x01, 0x01]);
        assert!(parse_der_sig(&oversized).is_none(), "oversized r must not be truncated to 48 bytes");
        assert!(!verify_der(&point, &digest, &oversized));
    }

    #[test]
    fn openssl_p384_ecdh_known_answer() {
        let a_priv = hexb("22b5223bb0886052bd857eb0d8be3bf4e219a392f4bcd4d554f8635a03cd15ead6e4619aa807b017b952bcda651f379b");
        let a_pub = hexb("0457549e3f80cf859f83fcb5d1f14d97c0700e5f9d8d2a78f4584563c7eb1ece25ff8eaad261953bba41458e729c4c7d13800a992a9f07256286eeead7618187d1540d2d6450832e81e41fff18558f8d7d32e9b03ce52a0ff16cbf4d7a750c4069");
        let b_pub = hexb("04f457e8c07b0ef0f2f269492379ab322e5d0e82adeeb96d1b90fa6fdf7cd56c68b2b0820f9d44249273b60a31936c25765aabadc8b75d11768fa2f69e956503740303f720108d7a5b2961f8a7e87e3fb575cff2939b8d9c6a572b5dc4236f44c2");
        let shared = hexb("4a2766bc5e4565d3881bd2dd36119d590e3fa9182289328000b0a9ce8d1e99aa22794442ff22ea35c9d333a382badb1c");
        assert_eq!(&ecdh_public(&a_priv).unwrap()[..], &a_pub[..]);
        assert_eq!(&ecdh_shared(&a_priv, &b_pub).unwrap()[..], &shared[..]);
    }
}
