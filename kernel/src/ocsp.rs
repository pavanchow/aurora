//! Strict parser and verifier for an issuer-signed OCSP Good response.
//!
//! This is intentionally narrow: no network fetch, no nonce, no delegated
//! responder yet. It accepts only an OCSPResponse with responseStatus successful,
//! BasicOCSPResponse, SHA-256 CertID for the presented issuer and serial, a good
//! status, a valid nextUpdate, and a signature made by the chain's issuer cert.

#![allow(dead_code)]

use crate::certchain::verify_signature;
use crate::x509::{self, Cert, DateTime};

const OID_OCSP_BASIC: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcspError {
    Malformed,
    MissingStaple,
    Unsuccessful,
    UnsupportedAlgorithm,
    UnsupportedExtension,
    BadCertId,
    Revoked,
    UnknownStatus,
    NotYetValid,
    Expired,
    MissingNextUpdate,
    BadSignature,
    MissingIssuer,
}

impl OcspError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "OCSP response malformed",
            Self::MissingStaple => "OCSP response missing",
            Self::Unsuccessful => "OCSP response status was not successful",
            Self::UnsupportedAlgorithm => "OCSP response used an unsupported algorithm",
            Self::UnsupportedExtension => "OCSP response carried an unsupported extension",
            Self::BadCertId => "OCSP CertID does not match the presented certificate",
            Self::Revoked => "certificate revoked by OCSP",
            Self::UnknownStatus => "certificate status is unknown to OCSP",
            Self::NotYetValid => "OCSP response is not yet valid",
            Self::Expired => "OCSP response is stale",
            Self::MissingNextUpdate => "OCSP response has no nextUpdate",
            Self::BadSignature => "OCSP response signature did not verify",
            Self::MissingIssuer => "issuer certificate was not presented for OCSP validation",
        }
    }
}

fn tlv(input: &[u8], pos: usize) -> Option<(u8, &[u8], usize)> {
    let tag = *input.get(pos)?;
    let first = *input.get(pos + 1)?;
    let (len, header) = if first & 0x80 == 0 {
        (first as usize, 2)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *input.get(pos + 2 + i)? as usize;
        }
        (len, 2 + n)
    };
    let start = pos.checked_add(header)?;
    let end = start.checked_add(len)?;
    Some((tag, input.get(start..end)?, end))
}

fn sequence(input: &[u8]) -> Option<&[u8]> {
    let (tag, body, end) = tlv(input, 0)?;
    if tag != 0x30 || end != input.len() {
        return None;
    }
    Some(body)
}

fn bitstring(input: &[u8]) -> Option<&[u8]> {
    if input.first() != Some(&0) || input.len() < 2 {
        return None;
    }
    Some(&input[1..])
}

fn matches_sha256_algorithm(alg: &[u8]) -> bool {
    let Some((tag, oid, end)) = tlv(alg, 0) else {
        return false;
    };
    if tag != 0x06 || oid != OID_SHA256 {
        return false;
    }
    // RFC 4055 permits NULL parameters for SHA-256, or their absence.
    if end == alg.len() {
        return true;
    }
    let Some((p_tag, p_body, p_end)) = tlv(alg, end) else {
        return false;
    };
    p_tag == 0x05 && p_body.is_empty() && p_end == alg.len()
}

/// Parse a TLS 1.3 CertificateEntry `status_request` extension body (the
/// CertificateStatus enum). Returns the OCSPResponse DER for status_type=ocsp.
pub fn ocsp_response_from_status_request(ext: &[u8]) -> Option<&[u8]> {
    if *ext.first()? != 1 {
        return None;
    }
    let len = ((*ext.get(1)? as usize) << 16)
        | ((*ext.get(2)? as usize) << 8)
        | *ext.get(3)? as usize;
    if len == 0 || ext.len() != 4 + len {
        return None;
    }
    Some(&ext[4..])
}

fn cert_id_matches(
    cert_id: &[u8],
    issuer: &Cert<'_>,
    serial: &[u8],
) -> Option<bool> {
    let (t_hash, hash_alg, end) = tlv(cert_id, 0)?;
    if t_hash != 0x30 || !matches_sha256_algorithm(hash_alg) {
        return Some(false);
    }
    let (t_name, name_hash, n1) = tlv(cert_id, end)?;
    let (t_key, key_hash, n2) = tlv(cert_id, n1)?;
    let (t_serial, ocsp_serial, consume) = tlv(cert_id, n2)?;
    if consume != cert_id.len() || t_name != 0x04 || t_key != 0x04 || t_serial != 0x02 {
        return None;
    }
    if name_hash != crate::sha2::sha256(issuer.subject_raw)
        || key_hash != crate::sha2::sha256(issuer.spki_key)
    {
        return Some(false);
    }
    // DER INTEGER contents include their sign and canonical encoding. Do not
    // strip leading zeroes: 0x80 (-128) and 0x0080 (+128) are different values.
    Some(serial == ocsp_serial)
}

fn validate_single(
    single: &[u8],
    issuer: &Cert<'_>,
    serial: &[u8],
    now: DateTime,
) -> Result<Option<()>, OcspError> {
    let (tag, cert_id, mut p) = tlv(single, 0).ok_or(OcspError::Malformed)?;
    if tag != 0x30 {
        return Err(OcspError::Malformed);
    }
    let (status_tag, status_body, next) = tlv(single, p).ok_or(OcspError::Malformed)?;
    p = next;
    let (t_this, this_bytes, next) = tlv(single, p).ok_or(OcspError::Malformed)?;
    if t_this != 0x18 {
        return Err(OcspError::Malformed);
    }
    let this_update = x509::parse_generalized_time(this_bytes).ok_or(OcspError::Malformed)?;
    p = next;
    let mut next_update = None;
    if p < single.len() {
        let (t, body, next) = tlv(single, p).ok_or(OcspError::Malformed)?;
        if t == 0xA0 {
            let (t_time, time_bytes, used) = tlv(body, 0).ok_or(OcspError::Malformed)?;
            if t_time != 0x18 || used != body.len() {
                return Err(OcspError::Malformed);
            }
            next_update = Some(
                x509::parse_generalized_time(time_bytes).ok_or(OcspError::Malformed)?,
            );
            p = next;
        }
    }
    if p != single.len() {
        return Err(OcspError::UnsupportedExtension);
    }
    if !cert_id_matches(cert_id, issuer, serial).ok_or(OcspError::Malformed)? {
        return Ok(None);
    }
    match status_tag {
        0x80 if status_body.is_empty() => {}
        0xA1 => return Err(OcspError::Revoked),
        0x82 if status_body.is_empty() => return Err(OcspError::UnknownStatus),
        _ => return Err(OcspError::Malformed),
    }
    if now < this_update {
        return Err(OcspError::NotYetValid);
    }
    let next_update = next_update.ok_or(OcspError::MissingNextUpdate)?;
    if now > next_update {
        return Err(OcspError::Expired);
    }
    Ok(Some(()))
}

/// Verify the leaf certificate's stapled OCSP response in a TLS 1.3 Certificate
/// message. The chain must already have passed `certchain::verify_message`.
pub fn verify_stapled_certificate_message(msg: &[u8], now: DateTime) -> Result<(), OcspError> {
    let mut ders: [&[u8]; crate::certchain::MAX_CHAIN] = [&[]; crate::certchain::MAX_CHAIN];
    let (count, _) = crate::certchain::split_certs(msg, &mut ders).ok_or(OcspError::Malformed)?;
    if count < 2 {
        return Err(OcspError::MissingIssuer);
    }
    let leaf = x509::parse_certificate(ders[0]).ok_or(OcspError::Malformed)?;
    let issuer = x509::parse_certificate(ders[1]).ok_or(OcspError::Malformed)?;
    let ext = crate::certchain::leaf_status_request(msg).ok_or(OcspError::MissingStaple)?;
    let response = ocsp_response_from_status_request(ext).ok_or(OcspError::UnsupportedAlgorithm)?;
    verify_response(response, &issuer, leaf.serial, now)
}

/// Verify one issuer-signed BasicOCSPResponse for `issuer` and `serial`.
pub fn verify_response(
    response: &[u8],
    issuer: &Cert<'_>,
    serial: &[u8],
    now: DateTime,
) -> Result<(), OcspError> {
    let (tag, body, used) = tlv(response, 0).ok_or(OcspError::Malformed)?;
    if tag != 0x30 || used != response.len() {
        return Err(OcspError::Malformed);
    }
    let mut p = 0;
    let (t_status, status, next) = tlv(body, p).ok_or(OcspError::Malformed)?;
    if t_status != 0x0a || status.len() != 1 {
        return Err(OcspError::Malformed);
    }
    if status[0] != 0 {
        return Err(OcspError::Unsuccessful);
    }
    p = next;
    if p == body.len() {
        return Err(OcspError::MissingStaple);
    }
    let (t_rb, rb, next) = tlv(body, p).ok_or(OcspError::Malformed)?;
    if t_rb != 0xA0 || next != body.len() {
        return Err(OcspError::Malformed);
    }
    let rb = sequence(rb).ok_or(OcspError::Malformed)?;
    let (t_oid, oid, p) = tlv(rb, 0).ok_or(OcspError::Malformed)?;
    if t_oid != 0x06 {
        return Err(OcspError::Malformed);
    }
    if oid != OID_OCSP_BASIC {
        return Err(OcspError::UnsupportedAlgorithm);
    }
    let (t_octets, basic, end) = tlv(rb, p).ok_or(OcspError::Malformed)?;
    if t_octets != 0x04 || end != rb.len() {
        return Err(OcspError::Malformed);
    }

    let basic = sequence(basic).ok_or(OcspError::Malformed)?;
    let (t_tbs, tbs_body, tbs_end) = tlv(basic, 0).ok_or(OcspError::Malformed)?;
    if t_tbs != 0x30 {
        return Err(OcspError::Malformed);
    }
    let tbs = &basic[..tbs_end];
    let (t_alg, alg, p) = tlv(basic, tbs_end).ok_or(OcspError::Malformed)?;
    if t_alg != 0x30 {
        return Err(OcspError::Malformed);
    }
    let (t_sig, sig_bits, end) = tlv(basic, p).ok_or(OcspError::Malformed)?;
    if t_sig != 0x03 {
        return Err(OcspError::Malformed);
    }
    let sig = bitstring(sig_bits).ok_or(OcspError::Malformed)?;
    if end < basic.len() {
        // Optional [0] certs. We do not use delegated responders yet; embedded
        // certificates do not change who signed this response.
        let (t_rest, _, rest_end) = tlv(basic, end).ok_or(OcspError::Malformed)?;
        if t_rest != 0xA0 || rest_end != basic.len() {
            return Err(OcspError::Malformed);
        }
    }
    let sig_alg = x509::parse_alg_oid_sig(alg);
    if !verify_signature(sig_alg, issuer.spki_alg, issuer.spki_key, tbs, sig) {
        return Err(OcspError::BadSignature);
    }

    let mut p = 0;
    let (t_ver, ver_body, next) = tlv(tbs_body, p).ok_or(OcspError::Malformed)?;
    if t_ver == 0xA0 {
        let (t_int, version, used) = tlv(ver_body, 0).ok_or(OcspError::Malformed)?;
        if t_int != 0x02 || version != [0] || used != ver_body.len() {
            return Err(OcspError::Malformed);
        }
        p = next;
    }
    let (t_rid, _, next) = tlv(tbs_body, p).ok_or(OcspError::Malformed)?;
    if t_rid != 0xA1 && t_rid != 0x82 {
        return Err(OcspError::Malformed);
    }
    p = next;
    let (t_time, produced_bytes, next) = tlv(tbs_body, p).ok_or(OcspError::Malformed)?;
    if t_time != 0x18 {
        return Err(OcspError::Malformed);
    }
    let produced_at = x509::parse_generalized_time(produced_bytes).ok_or(OcspError::Malformed)?;
    p = next;
    let (t_responses, responses, next) = tlv(tbs_body, p).ok_or(OcspError::Malformed)?;
    if t_responses != 0x30 {
        return Err(OcspError::Malformed);
    }
    if next != tbs_body.len() {
        return Err(OcspError::UnsupportedExtension);
    }
    if produced_at > now {
        return Err(OcspError::NotYetValid);
    }
    let mut found = false;
    let mut p = 0;
    while p < responses.len() {
        let (t_single, single, next) = tlv(responses, p).ok_or(OcspError::Malformed)?;
        if t_single != 0x30 {
            return Err(OcspError::Malformed);
        }
        if validate_single(single, issuer, serial, now)?.is_some() {
            found = true;
        }
        p = next;
    }
    if found {
        Ok(())
    } else {
        Err(OcspError::BadCertId)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEAF: &[u8] = include_bytes!("../../logic/testdata/ocsp-leaf.der");
    const ISSUER: &[u8] = include_bytes!("../../logic/testdata/ocsp-issuer.der");
    const GOOD: &[u8] = include_bytes!("../../logic/testdata/ocsp-good.der");
    const REVOKED: &[u8] = include_bytes!("../../logic/testdata/ocsp-revoked.der");
    const BADSIG: &[u8] = include_bytes!("../../logic/testdata/ocsp-badsig.der");

    fn now() -> DateTime {
        DateTime::from_unix(1_800_000_000).unwrap()
    }

    #[test]
    fn issuer_signed_good_response_verifies() {
        let leaf = x509::parse_certificate(LEAF).unwrap();
        let issuer = x509::parse_certificate(ISSUER).unwrap();
        assert!(verify_response(GOOD, &issuer, leaf.serial, now()).is_ok());
        assert_eq!(verify_response(REVOKED, &issuer, leaf.serial, now()), Err(OcspError::Revoked));
        assert_eq!(verify_response(BADSIG, &issuer, leaf.serial, now()), Err(OcspError::BadSignature));
    }

    #[test]
    fn serial_and_validity_are_checked() {
        let leaf = x509::parse_certificate(LEAF).unwrap();
        let issuer = x509::parse_certificate(ISSUER).unwrap();
        assert_eq!(verify_response(GOOD, &issuer, &[0x01], now()), Err(OcspError::BadCertId));
        let mut padded = std::vec![0u8];
        padded.extend_from_slice(leaf.serial);
        assert_eq!(verify_response(GOOD, &issuer, &padded, now()), Err(OcspError::BadCertId));
        let early = DateTime::from_unix(1_700_000_000).unwrap();
        assert_eq!(verify_response(GOOD, &issuer, leaf.serial, early), Err(OcspError::NotYetValid));
        let late = DateTime::from_unix(1_900_000_000).unwrap();
        assert_eq!(verify_response(GOOD, &issuer, leaf.serial, late), Err(OcspError::Expired));
    }

    #[test]
    fn malformed_and_truncated_responses_fail_closed() {
        let leaf = x509::parse_certificate(LEAF).unwrap();
        let issuer = x509::parse_certificate(ISSUER).unwrap();
        assert_eq!(verify_response(&[], &issuer, leaf.serial, now()), Err(OcspError::Malformed));
        for n in [1usize, 4, 10, GOOD.len() - 1] {
            assert!(verify_response(&GOOD[..n], &issuer, leaf.serial, now()).is_err());
        }
    }

    #[test]
    fn status_request_extension_only_accepts_ocsp() {
        assert_eq!(ocsp_response_from_status_request(&[1, 0, 0, 3, 2, 3, 4]), Some(&[2u8, 3, 4][..]));
        assert_eq!(ocsp_response_from_status_request(&[2, 0, 0, 3, 2, 3, 4]), None);
        assert_eq!(ocsp_response_from_status_request(&[1, 0, 0, 4, 2, 3]), None);
        assert_eq!(ocsp_response_from_status_request(&[1]), None);
        assert_eq!(ocsp_response_from_status_request(&[]), None);
    }

    fn certificate_message(response: Option<&[u8]>) -> std::vec::Vec<u8> {
        let mut list = std::vec::Vec::new();
        let mut add_entry = |der: &[u8], ext: Option<&[u8]>| {
            let n = der.len();
            list.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8]);
            list.extend_from_slice(der);
            if let Some(body) = ext {
                let mut status = std::vec![1u8];
                status.extend_from_slice(&[(body.len() >> 16) as u8, (body.len() >> 8) as u8, body.len() as u8]);
                status.extend_from_slice(body);
                let mut extension = std::vec::Vec::new();
                extension.extend_from_slice(&5u16.to_be_bytes());
                extension.extend_from_slice(&(status.len() as u16).to_be_bytes());
                extension.extend_from_slice(&status);
                list.extend_from_slice(&(extension.len() as u16).to_be_bytes());
                list.extend_from_slice(&extension);
            } else {
                list.extend_from_slice(&[0, 0]);
            }
        };
        add_entry(LEAF, response);
        add_entry(ISSUER, None);
        let mut body = std::vec![0u8];
        body.extend_from_slice(&[(list.len() >> 16) as u8, (list.len() >> 8) as u8, list.len() as u8]);
        body.extend_from_slice(&list);
        let mut msg = std::vec![crate::tls::HS_CERTIFICATE, 0, 0, 0];
        msg[1] = (body.len() >> 16) as u8;
        msg[2] = (body.len() >> 8) as u8;
        msg[3] = body.len() as u8;
        msg.extend_from_slice(&body);
        msg
    }

    #[test]
    fn nested_status_request_message_is_checked() {
        let msg = certificate_message(Some(GOOD));
        assert!(verify_stapled_certificate_message(&msg, now()).is_ok());
        let missing = certificate_message(None);
        assert_eq!(verify_stapled_certificate_message(&missing, now()), Err(OcspError::MissingStaple));
        let bad = certificate_message(Some(BADSIG));
        assert_eq!(verify_stapled_certificate_message(&bad, now()), Err(OcspError::BadSignature));
    }

}
