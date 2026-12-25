#![allow(dead_code)]
//! X.509 certificate-chain verification for TLS 1.3 server authentication.
//!
//! Pure `core`, no `alloc`, no external crates. Given the certificates a server
//! presents in its TLS 1.3 Certificate message (leaf first, then intermediates),
//! this walks from the leaf up, verifying each certificate's signature under its
//! issuer's public key, until it reaches a certificate signed by an embedded
//! trust anchor (`trust_store`). Issuers are matched by exact DER Subject/Issuer
//! Name equality and must assert `basicConstraints cA = TRUE`. Any break in that
//! path (no issuer found, issuer not a CA, bad signature, unsupported algorithm)
//! is a hard rejection: there is no "fall back to trusting the leaf".
//!
//! Supported signature algorithms for chain links: ECDSA-P256-SHA256, Ed25519,
//! and RSA PKCS#1 v1.5 with SHA-256, all from the in-tree from-scratch verifiers.

use crate::ecdsa_p256;
use crate::ecdsa_p384;
use crate::ed25519;
use crate::sha2;
use crate::trust_store::{self, TrustedRoot};
use crate::x509::{self, Cert, DateTime, ExtError, ExtensionFacts, SigAlg, SpkiAlg};

/// The maximum number of certificates accepted in a presented chain. A real leaf
/// plus a handful of intermediates never approaches this; the bound stops a peer
/// from forcing unbounded work with a giant certificate list.
pub const MAX_CHAIN: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainError {
    /// The Certificate message or a certificate in it did not parse.
    BadEncoding,
    /// No certificates were presented.
    Empty,
    /// More than `MAX_CHAIN` certificates were presented.
    TooLong,
    /// Walked the whole presented chain without reaching an embedded trust anchor.
    UntrustedRoot,
    /// A certificate's signature did not verify under its issuer's key.
    BadSignature,
    /// A certificate used as an issuer did not assert `cA = TRUE`.
    IssuerNotCa,
    /// A chain link used a signature algorithm Aurora cannot verify.
    UnsupportedSig,
    /// A certificate is not yet inside its validity window.
    NotYetValid,
    /// A certificate is past notAfter.
    Expired,
    /// A critical extension is not understood by this strict profile.
    UnsupportedCriticalExtension,
    /// A certificate contains a duplicate extension OID.
    DuplicateExtension,
    /// An issuer's basicConstraints pathLenConstraint was exceeded.
    PathLenExceeded,
    /// An issuer's basicConstraints extension is not marked critical.
    BasicConstraintsNotCritical,
    /// A presented issuer is not allowed to sign certificates.
    MissingKeyCertSign,
    /// The leaf (or a constrained CA) is not valid for TLS server auth.
    MissingServerAuth,
    /// The leaf lacks the digitalSignature key usage.
    MissingDigitalSignature,
    /// The leaf asserts CA basicConstraints.
    LeafIsCa,
    /// A presented CA's nameConstraints do not permit a subordinate name.
    NameConstraintsExceeded,
    /// A nameConstraints extension uses a form this verifier cannot process.
    UnsupportedNameConstraints,
    /// Certificate entries in the TLS message are not in issuer order.
    BadChainOrder,
}

impl ChainError {
    pub fn as_str(self) -> &'static str {
        match self {
            ChainError::BadEncoding => "certificate chain did not parse",
            ChainError::Empty => "server presented no certificate",
            ChainError::TooLong => "certificate chain too long",
            ChainError::UntrustedRoot => "no path to an embedded trusted root",
            ChainError::BadSignature => "a chain signature did not verify",
            ChainError::IssuerNotCa => "an issuer certificate is not a CA",
            ChainError::UnsupportedSig => "unsupported chain signature algorithm",
            ChainError::NotYetValid => "a certificate is not yet valid",
            ChainError::Expired => "a certificate has expired",
            ChainError::UnsupportedCriticalExtension => {
                "certificate has an unsupported critical extension"
            }
            ChainError::DuplicateExtension => "certificate has a duplicate extension",
            ChainError::PathLenExceeded => "certificate path length constraint exceeded",
            ChainError::BasicConstraintsNotCritical => "issuer basicConstraints is not critical",
            ChainError::MissingKeyCertSign => "issuer is not permitted to sign certificates",
            ChainError::MissingServerAuth => "certificate is not valid for server authentication",
            ChainError::MissingDigitalSignature => {
                "leaf key usage does not permit digital signatures"
            }
            ChainError::LeafIsCa => "leaf certificate asserts CA basicConstraints",
            ChainError::NameConstraintsExceeded => "certificate name constraint exceeded",
            ChainError::UnsupportedNameConstraints => "unsupported certificate name constraint",
            ChainError::BadChainOrder => "certificate chain entries are not in issuer order",
        }
    }
}

/// Verify the certificate chain presented in a TLS 1.3 Certificate handshake
/// message (`msg` includes the 4-byte handshake header) against the embedded
/// trust store at a caller-supplied time. The clock is mandatory: there is no
/// legacy overload that silently skips certificate validity checks.
pub fn verify_message(msg: &[u8], now: DateTime) -> Result<&[u8], ChainError> {
    let mut ders: [&[u8]; MAX_CHAIN] = [&[]; MAX_CHAIN];
    let (count, overflow) = split_certs(msg, &mut ders).ok_or(ChainError::BadEncoding)?;
    if count == 0 {
        return Err(ChainError::Empty);
    }
    if overflow {
        return Err(ChainError::TooLong);
    }
    let public_result = verify_ders(&ders[..count], trust_store::roots(), now);
    if public_result.is_ok() {
        return Ok(ders[0]);
    }
    // The test CA's private key is committed to the repository. It is therefore
    // only an acceptable anchor in builds explicitly enabled for the boot gate.
    #[cfg(any(test, feature = "test-anchors"))]
    if verify_ders(&ders[..count], trust_store::test_roots(), now).is_ok() {
        return Ok(ders[0]);
    }
    Err(public_result.err().unwrap_or(ChainError::UntrustedRoot))
}

/// Verify an already-split chain (`ders[0]` = leaf, then intermediates) against
/// `roots` at `now`. The core routine, exercised directly by host tests.
///
/// The TLS Certificate message order is authoritative: each entry must be the
/// issuer of the one before it. This avoids an unbounded path-building search
/// and lets the pathLenConstraint count be computed directly from the order.
fn non_self_issued_below(certs: &[Option<Cert<'_>>], end: usize) -> usize {
    let mut below = 0usize;
    for c in certs.iter().take(end).skip(1).flatten() {
        if c.issuer != c.subject_raw {
            below += 1;
        }
    }
    below
}

fn anchor_path_len_allows(root: &TrustedRoot, below: usize) -> bool {
    root.path_len.is_none_or(|limit| below <= limit as usize)
}

pub fn verify_ders(ders: &[&[u8]], roots: &[TrustedRoot], now: DateTime) -> Result<(), ChainError> {
    if ders.is_empty() {
        return Err(ChainError::Empty);
    }
    if ders.len() > MAX_CHAIN {
        return Err(ChainError::TooLong);
    }
    let mut certs: [Option<Cert>; MAX_CHAIN] = core::array::from_fn(|_| None);
    let mut facts = [ExtensionFacts::default(); MAX_CHAIN];
    for (i, d) in ders.iter().enumerate() {
        certs[i] = Some(x509::parse_certificate(d).ok_or(ChainError::BadEncoding)?);
    }
    let n = ders.len();

    // Validate every presented certificate's time and extensions once. The
    // strict profile requires explicit key usage and server-auth EKU on the leaf,
    // and explicit CA/keyCertSign on every presented issuer.
    for i in 0..n {
        let cert = certs[i].as_ref().ok_or(ChainError::BadEncoding)?;
        if now < cert.not_before {
            return Err(ChainError::NotYetValid);
        }
        if now > cert.not_after {
            return Err(ChainError::Expired);
        }
        let f = cert.inspect_extensions().map_err(ext_error)?;
        facts[i] = f;

        if i == 0 {
            if f.basic_constraints.map(|b| b.ca).unwrap_or(false) {
                return Err(ChainError::LeafIsCa);
            }
            if f.name_constraints {
                return Err(ChainError::LeafIsCa);
            }
            if !f.key_usage.map(|k| k.digital_signature).unwrap_or(false) {
                return Err(ChainError::MissingDigitalSignature);
            }
            if !f.extended_key_usage.map(|e| e.server_auth).unwrap_or(false) {
                return Err(ChainError::MissingServerAuth);
            }
        } else {
            let bc = f.basic_constraints.ok_or(ChainError::IssuerNotCa)?;
            if !bc.ca {
                return Err(ChainError::IssuerNotCa);
            }
            if !f.basic_constraints_critical {
                return Err(ChainError::BasicConstraintsNotCritical);
            }
            if !f.key_usage.map(|k| k.key_cert_sign).unwrap_or(false) {
                return Err(ChainError::MissingKeyCertSign);
            }
            if let Some(eku) = f.extended_key_usage {
                if !(eku.server_auth || eku.any) {
                    return Err(ChainError::MissingServerAuth);
                }
            }
        }
    }

    // Trusted Transport Layer Security certificate_list order: leaf, then its
    // issuer, and so on. Every presented link must match the adjacent entry.
    for i in 0..n.saturating_sub(1) {
        let cert = certs[i].as_ref().ok_or(ChainError::BadEncoding)?;
        let issuer = certs[i + 1].as_ref().ok_or(ChainError::BadEncoding)?;
        if cert.issuer != issuer.subject_raw {
            return Err(ChainError::BadChainOrder);
        }
        if !verify_cert_sig(cert, issuer.spki_alg, issuer.spki_key) {
            return Err(ChainError::BadSignature);
        }
    }

    // pathLenConstraint counts non-self-issued intermediate CAs below a CA,
    // excluding the leaf. With ordered entries this is a simple look-behind.
    for j in 1..n {
        let _ca = certs[j].as_ref().ok_or(ChainError::BadEncoding)?;
        if let Some(limit) = facts[j].basic_constraints.and_then(|b| b.path_len) {
            let mut below = 0usize;
            for c in certs.iter().take(j).skip(1) {
                let c = c.as_ref().ok_or(ChainError::BadEncoding)?;
                if c.issuer != c.subject_raw {
                    below += 1;
                }
            }
            if below > limit as usize {
                return Err(ChainError::PathLenExceeded);
            }
        }
    }

    // Name constraints on each presented CA apply to every certificate below
    // it. The SASL-style RFC 5280 exception: self-issued intermediates are not
    // checked except when they are the target leaf. Trust-anchor certificates
    // with name constraints are excluded by the anchor generator.
    for j in 1..n {
        if !facts[j].name_constraints {
            continue;
        }
        let ca = certs[j].as_ref().ok_or(ChainError::BadEncoding)?;
        let nc = ca
            .name_constraints_value()
            .ok_or(ChainError::UnsupportedNameConstraints)?;
        for (i, child) in certs.iter().enumerate().take(j) {
            let child = child.as_ref().ok_or(ChainError::BadEncoding)?;
            if i > 0 && child.issuer == child.subject_raw {
                continue;
            }
            if !child.satisfies_name_constraints(nc) {
                return Err(ChainError::NameConstraintsExceeded);
            }
        }
    }

    // The top presented certificate must be signed by an anchor. Try every
    // matching anchor: two roots can legitimately share a Subject Name and only
    // the second may be the right key. Do not return early on the first miss.
    let top = certs[n - 1].as_ref().ok_or(ChainError::BadEncoding)?;
    let mut subject_matched = false;
    let mut anchor_path_len_exceeded = false;
    // Some servers send a root certificate itself, often a cross-signed copy.
    // If that certificate's Subject and SPKI equal a configured anchor, it is
    // the anchor; its outer issuer signature is not a path input. The top
    // certificate is the anchor, so it is excluded from the intermediate count.
    for root in roots {
        if root.subject == top.subject_raw
            && root.spki_alg == top.spki_alg
            && root.key == top.spki_key
        {
            if anchor_path_len_allows(root, non_self_issued_below(&certs, n - 1)) {
                return Ok(());
            }
            anchor_path_len_exceeded = true;
        }
    }
    for root in roots {
        if root.subject == top.issuer {
            subject_matched = true;
            if verify_cert_sig(top, root.spki_alg, root.key) {
                if anchor_path_len_allows(root, non_self_issued_below(&certs, n)) {
                    return Ok(());
                }
                anchor_path_len_exceeded = true;
            }
        }
    }
    if anchor_path_len_exceeded {
        Err(ChainError::PathLenExceeded)
    } else if subject_matched {
        Err(ChainError::BadSignature)
    } else {
        Err(ChainError::UntrustedRoot)
    }
}

fn ext_error(e: ExtError) -> ChainError {
    match e {
        ExtError::Malformed => ChainError::BadEncoding,
        ExtError::DuplicateExtension => ChainError::DuplicateExtension,
        ExtError::UnsupportedCriticalExtension => ChainError::UnsupportedCriticalExtension,
    }
}

/// Verify `cert`'s signature over its TBSCertificate using an issuer public key
/// given as `(algorithm, key bytes)`. The key bytes are the issuer's raw
/// subjectPublicKey contents: a 65-byte SEC1 point for EC P-256, 32 bytes for
/// Ed25519.
fn verify_cert_sig(cert: &Cert, issuer_alg: SpkiAlg, issuer_key: &[u8]) -> bool {
    verify_signature(cert.sig_alg, issuer_alg, issuer_key, cert.tbs, cert.signature)
}

/// Verify a signature made by an issuer key over arbitrary signed bytes. Shared
/// by certificate validation and the optional OCSP response verifier.
pub(crate) fn verify_signature(
    sig_alg: SigAlg,
    issuer_alg: SpkiAlg,
    issuer_key: &[u8],
    signed: &[u8],
    signature: &[u8],
) -> bool {
    match sig_alg {
        SigAlg::EcdsaP256Sha256 => {
            if issuer_alg != SpkiAlg::EcP256 || issuer_key.len() != 65 || issuer_key[0] != 0x04 {
                return false;
            }
            let digest = sha2::sha256(signed);
            ecdsa_p256::verify_der(issuer_key, &digest, signature)
        }
        SigAlg::EcdsaP384Sha384 => {
            if issuer_alg != SpkiAlg::EcP384 || issuer_key.len() != 97 || issuer_key[0] != 0x04 {
                return false;
            }
            let digest = sha2::sha384(signed);
            ecdsa_p384::verify_der(issuer_key, &digest, signature)
        }
        SigAlg::Ed25519 => {
            if issuer_alg != SpkiAlg::Ed25519 || issuer_key.len() != 32 || signature.len() != 64 {
                return false;
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(issuer_key);
            let mut sig = [0u8; 64];
            sig.copy_from_slice(signature);
            ed25519::verify(&key, signed, &sig)
        }
        SigAlg::RsaPkcs1Sha256 => {
            issuer_alg == SpkiAlg::Rsa
                && crate::rsa::verify_pkcs1_sha256(issuer_key, signed, signature)
        }
        SigAlg::RsaPssSha256 => {
            issuer_alg == SpkiAlg::Rsa
                && crate::rsa::verify_pss_sha256(issuer_key, signed, signature)
        }
        SigAlg::Other => false,
    }
}

/// Split the CertificateEntry DERs out of a TLS 1.3 Certificate handshake message
/// (`msg` includes the 4-byte handshake header) into `out`, preserving the
/// message's lifetime. Returns `(count, overflow)`: `count` is the number of
/// entries actually stored (capped at `out.len()`), and `overflow` is true if the
/// message held more entries than `out` could hold. Returns `None` on malformed
/// framing. Certificate extensions per entry are skipped.
pub fn split_certs<'a>(msg: &'a [u8], out: &mut [&'a [u8]]) -> Option<(usize, bool)> {
    if msg.len() < 4 || msg[0] != crate::tls::HS_CERTIFICATE {
        return None;
    }
    let body_len = ((msg[1] as usize) << 16) | ((msg[2] as usize) << 8) | msg[3] as usize;
    let end = 4usize.checked_add(body_len)?;
    if end != msg.len() {
        return None;
    }
    let body = msg.get(4..end)?;
    let mut p = 0usize;
    // Server Certificate: certificate_request_context must be empty (RFC 8446).
    let ctx_len = *body.get(p)? as usize;
    if ctx_len != 0 {
        return None;
    }
    p += 1;
    // certificate_list: 3-byte length.
    let list_len = ((*body.get(p)? as usize) << 16)
        | ((*body.get(p + 1)? as usize) << 8)
        | *body.get(p + 2)? as usize;
    p += 3;
    let list_end = p.checked_add(list_len)?;
    if list_end != body.len() {
        return None;
    }
    let mut count = 0usize;
    let mut overflow = false;
    while p + 3 <= list_end {
        let cert_len =
            ((body[p] as usize) << 16) | ((body[p + 1] as usize) << 8) | body[p + 2] as usize;
        p += 3;
        let cend = p.checked_add(cert_len)?;
        if cend > list_end {
            return None;
        }
        let der = body.get(p..cend)?;
        if count < out.len() {
            out[count] = der;
        } else {
            overflow = true;
        }
        count += 1;
        p = cend;
        // per-entry extensions: 2-byte length + bytes, and every byte must be consumed.
        if p + 2 > list_end {
            return None;
        }
        let ext_len = ((body[p] as usize) << 8) | body[p + 1] as usize;
        if p + 2 + ext_len > list_end {
            return None;
        }
        p += 2 + ext_len;
    }
    if p != list_end {
        return None;
    }
    Some((core::cmp::min(count, out.len()), overflow))
}

/// Return the leaf CertificateEntry's `status_request` extension body, if
/// present. The message is assumed to have passed `split_certs` already; this
/// re-walks just the first entry and rejects duplicate status_request fields.
pub fn leaf_status_request(msg: &[u8]) -> Option<&[u8]> {
    if msg.len() < 4 || msg[0] != crate::tls::HS_CERTIFICATE {
        return None;
    }
    let body_len = ((msg[1] as usize) << 16) | ((msg[2] as usize) << 8) | msg[3] as usize;
    let body = msg.get(4..4usize.checked_add(body_len)?)?;
    let mut p = 0usize;
    if *body.get(p)? != 0 {
        return None;
    }
    p += 1;
    let list_len = ((*body.get(p)? as usize) << 16)
        | ((*body.get(p + 1)? as usize) << 8)
        | *body.get(p + 2)? as usize;
    p += 3;
    if p.checked_add(list_len)? != body.len() || p + 3 > body.len() {
        return None;
    }
    let cert_len = ((*body.get(p)? as usize) << 16)
        | ((*body.get(p + 1)? as usize) << 8)
        | *body.get(p + 2)? as usize;
    p += 3;
    let cert_end = p.checked_add(cert_len)?;
    if cert_end > body.len() {
        return None;
    }
    p = cert_end;
    let ext_len = ((*body.get(p)? as usize) << 8) | *body.get(p + 1)? as usize;
    p += 2;
    let exts = body.get(p..p.checked_add(ext_len)?)?;
    let mut found = None;
    let mut q = 0usize;
    while q < exts.len() {
        if q + 4 > exts.len() {
            return None;
        }
        let typ = ((exts[q] as u16) << 8) | exts[q + 1] as u16;
        let len = ((exts[q + 2] as usize) << 8) | exts[q + 3] as usize;
        let body_start = q.checked_add(4)?;
        let end = body_start.checked_add(len)?;
        let body = exts.get(body_start..end)?;
        if typ == 5 {
            if found.is_some() {
                return None;
            }
            found = Some(body);
        }
        q = end;
    }
    if q != exts.len() {
        return None;
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEAF: &[u8] = include_bytes!("../../logic/testdata/leaf.der");
    const INT: &[u8] = include_bytes!("../../logic/testdata/int.der");
    const ULEAF: &[u8] = include_bytes!("../../logic/testdata/uleaf.der");
    const UINT: &[u8] = include_bytes!("../../logic/testdata/uint.der");
    const BROKENLEAF: &[u8] = include_bytes!("../../logic/testdata/brokenleaf.der");
    const LEAFWRONG: &[u8] = include_bytes!("../../logic/testdata/leafwrong.der");

    fn test_now() -> DateTime {
        DateTime {
            year: 2030,
            month: 1,
            day: 1,
            hour: 0,
            min: 0,
            sec: 0,
        }
    }

    #[test]
    fn trusted_chain_accepts() {
        // leaf -> intermediate -> (issuer is the embedded test root): accepted.
        assert_eq!(
            verify_ders(&[LEAF, INT], trust_store::test_roots(), test_now()),
            Ok(())
        );
    }

    #[test]
    fn untrusted_root_rejected() {
        // A structurally valid chain whose root is not embedded must be rejected.
        assert_eq!(
            verify_ders(&[ULEAF, UINT], trust_store::test_roots(), test_now()),
            Err(ChainError::UntrustedRoot)
        );
    }

    #[test]
    fn broken_signature_rejected() {
        // The trusted intermediate signs the leaf, but the leaf signature bytes
        // were tampered: the intermediate->leaf link must fail to verify.
        assert_eq!(
            verify_ders(&[BROKENLEAF, INT], trust_store::test_roots(), test_now()),
            Err(ChainError::BadSignature)
        );
    }

    #[test]
    fn leaf_alone_is_untrusted() {
        // The leaf's issuer (the intermediate) is neither presented nor a root.
        assert_eq!(
            verify_ders(&[LEAF], trust_store::test_roots(), test_now()),
            Err(ChainError::UntrustedRoot)
        );
    }

    #[test]
    fn wrong_name_leaf_still_chains() {
        // The wrong-name leaf is a valid chain link (name matching is a separate
        // check the TLS layer performs); the chain itself must verify.
        assert_eq!(
            verify_ders(&[LEAFWRONG, INT], trust_store::test_roots(), test_now()),
            Ok(())
        );
    }

    const NEG_INT: &[u8] = include_bytes!("../../logic/testdata/neg_int.der");
    const NEG_GOOD: &[u8] = include_bytes!("../../logic/testdata/neg_good.der");
    const NEG_NOEKU: &[u8] = include_bytes!("../../logic/testdata/neg_noeku.der");
    const NEG_NOKU: &[u8] = include_bytes!("../../logic/testdata/neg_noku.der");
    const NEG_CLIENTEKU: &[u8] = include_bytes!("../../logic/testdata/neg_clienteku.der");
    const NEG_LEAFCA: &[u8] = include_bytes!("../../logic/testdata/neg_leafca.der");
    const NEG_BADCRIT: &[u8] = include_bytes!("../../logic/testdata/neg_badcrit.der");
    const NEG_NOSANS: &[u8] = include_bytes!("../../logic/testdata/neg_nosans.der");
    const NEG_NONCRIT_CA: &[u8] = include_bytes!("../../logic/testdata/neg_noncrit_ca.der");
    const NEG_NONCRIT_LEAF: &[u8] = include_bytes!("../../logic/testdata/neg_noncrit_leaf.der");
    const NEG_NOKEYSIGN_CA: &[u8] = include_bytes!("../../logic/testdata/neg_nokeysign_ca.der");
    const NEG_NOKEYSIGN_LEAF: &[u8] = include_bytes!("../../logic/testdata/neg_nokeysign_leaf.der");
    const NEG_PL0_CA: &[u8] = include_bytes!("../../logic/testdata/neg_pl0_ca.der");
    const NEG_PL0_LEAF: &[u8] = include_bytes!("../../logic/testdata/neg_pl0_leaf.der");
    const NEG_PL0_SUB: &[u8] = include_bytes!("../../logic/testdata/neg_pl0_sub.der");
    const NEG_PL0_SUB_LEAF: &[u8] = include_bytes!("../../logic/testdata/neg_pl0_sub_leaf.der");

    #[test]
    fn strict_profile_accepts_fully_constrained_chain() {
        assert_eq!(
            verify_ders(&[NEG_GOOD, NEG_INT], trust_store::test_roots(), test_now()),
            Ok(())
        );
    }

    #[test]
    fn extension_policy_rejects_missing_and_wrong_usage() {
        let roots = trust_store::test_roots();
        let now = test_now();
        assert_eq!(
            verify_ders(&[NEG_NOEKU, NEG_INT], roots, now),
            Err(ChainError::MissingServerAuth)
        );
        assert_eq!(
            verify_ders(&[NEG_NOKU, NEG_INT], roots, now),
            Err(ChainError::MissingDigitalSignature)
        );
        assert_eq!(
            verify_ders(&[NEG_CLIENTEKU, NEG_INT], roots, now),
            Err(ChainError::MissingServerAuth)
        );
        assert_eq!(
            verify_ders(&[NEG_LEAFCA, NEG_INT], roots, now),
            Err(ChainError::LeafIsCa)
        );
        assert_eq!(
            verify_ders(&[NEG_BADCRIT, NEG_INT], roots, now),
            Err(ChainError::UnsupportedCriticalExtension)
        );
        assert_eq!(
            verify_ders(&[NEG_NONCRIT_LEAF, NEG_NONCRIT_CA], roots, now),
            Err(ChainError::BasicConstraintsNotCritical)
        );
        assert_eq!(
            verify_ders(&[NEG_NOKEYSIGN_LEAF, NEG_NOKEYSIGN_CA], roots, now),
            Err(ChainError::MissingKeyCertSign)
        );
    }

    #[test]
    fn path_len_zero_allows_leaf_but_not_a_subordinate_ca() {
        let roots = trust_store::test_roots();
        let now = test_now();
        assert_eq!(verify_ders(&[NEG_PL0_LEAF, NEG_PL0_CA], roots, now), Ok(()));
        assert_eq!(
            verify_ders(&[NEG_PL0_SUB_LEAF, NEG_PL0_SUB, NEG_PL0_CA], roots, now),
            Err(ChainError::PathLenExceeded)
        );
    }

    #[test]
    fn trust_anchor_path_len_constraint_is_enforced() {
        let root = &trust_store::test_roots()[0];
        let tight = [TrustedRoot {
            subject: root.subject,
            spki_alg: root.spki_alg,
            key: root.key,
            path_len: Some(0),
        }];
        let enough = [TrustedRoot {
            subject: root.subject,
            spki_alg: root.spki_alg,
            key: root.key,
            path_len: Some(1),
        }];
        assert_eq!(
            verify_ders(&[LEAF, INT], &tight, test_now()),
            Err(ChainError::PathLenExceeded)
        );
        assert_eq!(verify_ders(&[LEAF, INT], &enough, test_now()), Ok(()));
    }

    #[test]
    fn trust_anchor_path_len_applies_when_the_root_is_presented() {
        let root = x509::parse_certificate(P384ROOT).expect("P-384 root fixture parses");
        let anchor = [TrustedRoot {
            subject: root.subject_raw,
            spki_alg: root.spki_alg,
            key: root.spki_key,
            path_len: Some(0),
        }];
        assert_eq!(
            verify_ders(&[P384LEAF, P384INT, P384ROOT], &anchor, test_now()),
            Err(ChainError::PathLenExceeded)
        );
    }

    #[test]
    fn validity_window_is_enforced() {
        let roots = trust_store::test_roots();
        let early = DateTime {
            year: 2000,
            month: 1,
            day: 1,
            hour: 0,
            min: 0,
            sec: 0,
        };
        let late = DateTime {
            year: 2200,
            month: 1,
            day: 1,
            hour: 0,
            min: 0,
            sec: 0,
        };
        assert_eq!(
            verify_ders(&[LEAF, INT], roots, early),
            Err(ChainError::NotYetValid)
        );
        assert_eq!(
            verify_ders(&[LEAF, INT], roots, late),
            Err(ChainError::Expired)
        );
    }

    #[test]
    fn cn_only_cert_never_matches_a_dns_host() {
        let int = x509::parse_certificate(NEG_INT).expect("negative intermediate parses");
        // This cert's CN is "Aurora Negative Test CA" and it has no SAN.
        assert!(!int.matches_dns("Aurora Negative Test CA"));
        let no_sans = x509::parse_certificate(NEG_NOSANS).expect("CN-only leaf parses");
        assert!(!no_sans.matches_dns("neg.aurora.test"));
    }

    #[test]
    fn all_matching_anchors_are_tried() {
        let good = [rsa_anchor()];
        let mixed = [
            TrustedRoot {
                subject: good[0].subject,
                spki_alg: SpkiAlg::Rsa,
                key: &[0u8; 32],
                path_len: None,
            },
            TrustedRoot {
                subject: good[0].subject,
                spki_alg: SpkiAlg::Rsa,
                key: good[0].key,
                path_len: None,
            },
        ];
        assert_eq!(verify_ders(&[RSALEAF, RSAINT], &mixed, test_now()), Ok(()));
    }

    const P384LEAF: &[u8] = include_bytes!("../../logic/testdata/p384leaf.der");
    const P384INT: &[u8] = include_bytes!("../../logic/testdata/p384int.der");
    const P384ROOT: &[u8] = include_bytes!("../../logic/testdata/p384root.der");

    #[test]
    fn p384_sha384_chain_accepts_under_its_own_anchor() {
        let root = x509::parse_certificate(P384ROOT).expect("P-384 root fixture parses");
        assert_eq!(root.spki_alg, SpkiAlg::EcP384);
        let leaf = x509::parse_certificate(P384LEAF).expect("P-384 leaf parses");
        assert_eq!(leaf.sig_alg, SigAlg::EcdsaP384Sha384);
        assert!(leaf.ec_p384_point().is_some());
        let anchor = [TrustedRoot {
            subject: root.subject_raw,
            spki_alg: root.spki_alg,
            key: root.spki_key,
            path_len: None,
        }];
        assert_eq!(
            verify_ders(&[P384LEAF, P384INT], &anchor, test_now()),
            Ok(())
        );
        let early = DateTime {
            year: 2000,
            month: 1,
            day: 1,
            hour: 0,
            min: 0,
            sec: 0,
        };
        assert_eq!(
            verify_ders(&[P384LEAF, P384INT], &anchor, early),
            Err(ChainError::NotYetValid)
        );
    }

    // RSA PKCS#1 v1.5 chain links: an all-RSA chain (leaf -> intermediate) anchored
    // to an RSA root. The root is supplied as a test anchor (the production store
    // embeds only the ECDSA test root), exercising the RSA chain-signature path.
    const RSALEAF: &[u8] = include_bytes!("../../logic/testdata/rsaleaf.der");
    const RSAINT: &[u8] = include_bytes!("../../logic/testdata/rsaint.der");
    const RSAROOT: &[u8] = include_bytes!("../../logic/testdata/rsaroot.der");

    fn rsa_anchor() -> TrustedRoot {
        let c = x509::parse_certificate(RSAROOT).expect("RSA root fixture parses");
        TrustedRoot {
            subject: c.subject_raw,
            spki_alg: c.spki_alg,
            key: c.spki_key,
            path_len: None,
        }
    }

    #[test]
    fn rsa_chain_accepts() {
        let anchor = [rsa_anchor()];
        assert_eq!(verify_ders(&[RSALEAF, RSAINT], &anchor, test_now()), Ok(()));
    }

    #[test]
    fn rsa_chain_wrong_anchor_rejected() {
        // The RSA chain must not verify against the ECDSA production root.
        assert_eq!(
            verify_ders(&[RSALEAF, RSAINT], trust_store::test_roots(), test_now()),
            Err(ChainError::UntrustedRoot)
        );
    }

    fn cert_message(ctx: &[u8], certs: &[&[u8]], trailing: &[u8], with_ext: bool) -> Vec<u8> {
        let mut list = Vec::new();
        for der in certs {
            let n = der.len();
            list.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8]);
            list.extend_from_slice(der);
            if with_ext {
                list.extend_from_slice(&[0, 0]);
            }
        }
        let mut body = vec![ctx.len() as u8];
        body.extend_from_slice(ctx);
        let n = list.len();
        body.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8]);
        body.extend_from_slice(&list);
        body.extend_from_slice(trailing);
        let mut msg = vec![crate::tls::HS_CERTIFICATE, 0, 0, 0];
        let n = body.len();
        msg[1] = (n >> 16) as u8;
        msg[2] = (n >> 8) as u8;
        msg[3] = n as u8;
        msg.extend_from_slice(&body);
        msg
    }

    #[test]
    fn certificate_message_framing_is_exact() {
        let good = cert_message(&[], &[LEAF], &[], true);
        let mut out = [&[][..]; MAX_CHAIN];
        assert_eq!(split_certs(&good, &mut out), Some((1, false)));
        let nonempty_ctx = cert_message(&[9], &[LEAF], &[], true);
        assert!(split_certs(&nonempty_ctx, &mut out).is_none());
        let trailing = cert_message(&[], &[LEAF], &[0], true);
        assert!(split_certs(&trailing, &mut out).is_none());
        let missing_ext = cert_message(&[], &[LEAF], &[], false);
        assert!(split_certs(&missing_ext, &mut out).is_none());
        let mut extra = good.clone();
        extra.push(0);
        assert!(split_certs(&extra, &mut out).is_none());
    }



    const PSS_ROOT: &[u8] = include_bytes!("../../logic/testdata/pss-root.der");
    const PSS_INT: &[u8] = include_bytes!("../../logic/testdata/pss-int.der");
    const PSS_LEAF: &[u8] = include_bytes!("../../logic/testdata/pss-leaf.der");

    const NC_ROOT: &[u8] = include_bytes!("../../logic/testdata/nc-root.der");
    const NC_INT: &[u8] = include_bytes!("../../logic/testdata/nc-int.der");
    const NC_GOOD: &[u8] = include_bytes!("../../logic/testdata/nc-good.der");
    const NC_EXACT: &[u8] = include_bytes!("../../logic/testdata/nc-exact.der");
    const NC_BADPREFIX: &[u8] = include_bytes!("../../logic/testdata/nc-badprefix.der");
    const NC_EXCLUDED: &[u8] = include_bytes!("../../logic/testdata/nc-excluded.der");
    const NC_BADIP: &[u8] = include_bytes!("../../logic/testdata/nc-badip.der");

    fn nc_anchor() -> TrustedRoot {
        let root = x509::parse_certificate(NC_ROOT).unwrap();
        TrustedRoot {
            subject: root.subject_raw,
            spki_alg: root.spki_alg,
            key: root.spki_key,
            path_len: None,
        }
    }

    #[test]
    fn name_constraints_are_enforced_for_san_dns_and_ip() {
        let anchor = [nc_anchor()];
        assert_eq!(verify_ders(&[NC_GOOD, NC_INT], &anchor, test_now()), Ok(()));
        assert_eq!(verify_ders(&[NC_EXACT, NC_INT], &anchor, test_now()), Ok(()));
        assert_eq!(
            verify_ders(&[NC_BADPREFIX, NC_INT], &anchor, test_now()),
            Err(ChainError::NameConstraintsExceeded)
        );
        assert_eq!(
            verify_ders(&[NC_EXCLUDED, NC_INT], &anchor, test_now()),
            Err(ChainError::NameConstraintsExceeded)
        );
        assert_eq!(
            verify_ders(&[NC_BADIP, NC_INT], &anchor, test_now()),
            Err(ChainError::NameConstraintsExceeded)
        );
    }

    #[test]
    fn rsa_pss_chain_signature_is_not_silently_accepted() {
        // Reviewer-generated RSA-PSS-SHA256 chain, retained as a regression:
        // the OCSP refactor briefly let this verify despite the advertised set.
        let root = x509::parse_certificate(PSS_ROOT).unwrap();
        let anchor = [TrustedRoot {
            subject: root.subject_raw,
            spki_alg: root.spki_alg,
            key: root.spki_key,
            path_len: None,
        }];
        assert_eq!(
            verify_ders(&[PSS_LEAF, PSS_INT], &anchor, test_now()),
            Err(ChainError::BadSignature)
        );
    }

}
