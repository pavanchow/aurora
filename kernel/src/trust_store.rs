#![allow(dead_code)]
//! Embedded trust anchors for TLS server authentication.
//!
//! Production builds trust the filtered Mozilla CA bundle in `public_roots.rs`.
//! The deterministic Aurora test root (whose private key is committed for the
//! QEMU gate) is compiled and accepted only when the `test-anchors` feature is
//! enabled or a host unit test is being built. A normal release build therefore
//! cannot be impersonated by anyone holding this repository's test key.

use crate::x509::SpkiAlg;

/// One embedded trust anchor.
pub struct TrustedRoot {
    /// DER of the root's Subject Name, the full TLV (tag+len+contents). Compared
    /// byte-for-byte against a candidate certificate's issuer Name.
    pub subject: &'static [u8],
    pub spki_alg: SpkiAlg,
    /// Public key material: EC P-256 is the SEC1 uncompressed point (0x04||X||Y),
    /// RSA is the SubjectPublicKey BIT STRING's RSAPublicKey DER, Ed25519 is 32 B.
    pub key: &'static [u8],
    /// Optional pathLenConstraint from the anchor certificate. A trust anchor
    /// has no certificate in the presented chain to carry this, so it must be
    /// stored with the anchor and enforced against the intermediates below it.
    pub path_len: Option<u16>,
}

/// The embedded public trust anchors, generated from a pinned Mozilla bundle by
/// `scripts/gen-public-roots.py`.
pub fn roots() -> &'static [TrustedRoot] {
    crate::public_roots::ROOTS
}

/// Test-only anchor. The private key is checked into the repository because the
/// local TLS server needs it, so this key must never be trusted by a release
/// identity. Gated by `test-anchors` (and by `cfg(test)` for host tests).
#[cfg(any(test, feature = "test-anchors"))]
const TEST_ROOT_SUBJECT: &[u8] = &[
    0x30, 0x1e, 0x31, 0x1c, 0x30, 0x1a, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x13, 0x41, 0x75, 0x72,
    0x6f, 0x72, 0x61, 0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41,
];
#[cfg(any(test, feature = "test-anchors"))]
const TEST_ROOT_KEY: &[u8] = &[
    0x04, 0x65, 0xe9, 0x1a, 0x36, 0x38, 0x9c, 0x87, 0x70, 0x2b, 0x44, 0xa9, 0xc8, 0x6b, 0xb9, 0x29,
    0xa2, 0x0b, 0x42, 0x9a, 0xc3, 0xa0, 0x31, 0x85, 0xe1, 0xd2, 0x44, 0xa5, 0xe9, 0x65, 0xc3, 0x57,
    0x93, 0xcd, 0x95, 0x63, 0xd0, 0xe4, 0xb9, 0xff, 0x78, 0x30, 0xe8, 0xf5, 0x47, 0xb3, 0x40, 0x52,
    0xaf, 0xf8, 0x49, 0xd2, 0x85, 0x02, 0x9d, 0x81, 0xf6, 0x3f, 0xfc, 0x30, 0xdc, 0x39, 0x87, 0xbd,
    0x90,
];

#[cfg(any(test, feature = "test-anchors"))]
static TEST_ROOTS: &[TrustedRoot] = &[TrustedRoot {
    subject: TEST_ROOT_SUBJECT,
    spki_alg: SpkiAlg::EcP256,
    key: TEST_ROOT_KEY,
    path_len: None,
}];

#[cfg(any(test, feature = "test-anchors"))]
pub fn test_roots() -> &'static [TrustedRoot] {
    TEST_ROOTS
}

/// The first anchor whose Subject Name equals `issuer`, if any. Verification
/// code must still try every matching anchor; this helper is for diagnostics.
pub fn find_by_subject(issuer: &[u8]) -> Option<&'static TrustedRoot> {
    roots().iter().find(|r| r.subject == issuer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_bundle_keeps_the_two_anchor_path_len_constraints() {
        assert_eq!(roots().iter().filter(|r| r.path_len.is_some()).count(), 2);
        assert!(roots().iter().any(|r| r.path_len == Some(1)));
        assert!(roots().iter().any(|r| r.path_len == Some(4)));
    }

    #[test]
    fn public_bundle_does_not_reintroduce_the_committed_test_key() {
        // test_roots exists in this host-test build because cfg(test) is set,
        // while roots() must still contain only the public Mozilla anchors.
        let test_subject = test_roots()[0].subject;
        assert!(!roots().iter().any(|r| r.subject == test_subject));
    }
}
