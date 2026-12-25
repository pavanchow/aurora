#![allow(dead_code)]

//! Minimal DER / X.509 certificate parser for TLS 1.3 server authentication.
//! Pure `core`, no `std`, no `alloc`, no external crates. Never panics on bad
//! input: every access goes through checked slicing and returns `None` instead.

// ---- DER tags -------------------------------------------------------------
const TAG_INTEGER: u8 = 0x02;
const TAG_BITSTRING: u8 = 0x03;
const TAG_OCTETSTRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_BOOLEAN: u8 = 0x01;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_UTCTIME: u8 = 0x17;
const TAG_GENTIME: u8 = 0x18;
const TAG_CTX_0: u8 = 0xA0; // [0] explicit (version)
const TAG_CTX_3: u8 = 0xA3; // [3] explicit (extensions)
const TAG_SAN_DNS: u8 = 0x82; // [2] IA5String dNSName inside GeneralName
const TAG_SAN_IP: u8 = 0x87; // [7] OCTET STRING iPAddress inside GeneralName

// ---- Object identifiers (DER contents, no tag/len) ------------------------
const OID_ED25519: &[u8] = &[0x2B, 0x65, 0x70];
const OID_EC_PUBKEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
const OID_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
const OID_ECDSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
const OID_ECDSA_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];
const OID_SHA256_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
const OID_RSA_PSS: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A];
const OID_CN: &[u8] = &[0x55, 0x04, 0x03]; // 2.5.4.3 commonName
const OID_SAN: &[u8] = &[0x55, 0x1D, 0x11]; // 2.5.29.17 subjectAltName
const OID_NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x1E]; // 2.5.29.30
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13]; // 2.5.29.19 basicConstraints
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F]; // 2.5.29.15 keyUsage
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x25]; // 2.5.29.37 extKeyUsage
const OID_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const OID_ANY_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x25, 0x00];

// ---- Public API -----------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpkiAlg {
    Ed25519,
    EcP256,
    EcP384,
    Rsa,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigAlg {
    Ed25519,
    EcdsaP256Sha256,
    EcdsaP384Sha384,
    RsaPkcs1Sha256,
    RsaPssSha256,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DateTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub min: u8,
    pub sec: u8,
}

impl DateTime {
    pub fn is_valid(&self) -> bool {
        let year = self.year as u32;
        if self.month < 1 || self.month > 12 || self.hour > 23 || self.min > 59 || self.sec > 59 {
            return false;
        }
        let leap =
            (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
        let dim = match self.month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 => {
                if leap {
                    29
                } else {
                    28
                }
            }
            _ => return false,
        };
        self.day >= 1 && self.day <= dim
    }

    /// Seconds since 1970-01-01T00:00:00Z. This is only used against an RTC
    /// value and for deterministic tests, never to reinterpret a malformed date.
    pub fn to_unix(self) -> Option<u64> {
        if !self.is_valid() || self.year < 1970 {
            return None;
        }
        let days = days_from_civil(self.year as i64, self.month as u32, self.day as u32);
        if days < 0 {
            return None;
        }
        (days as u64)
            .checked_mul(86_400)?
            .checked_add(self.hour as u64 * 3_600 + self.min as u64 * 60 + self.sec as u64)
    }

    pub fn from_unix(secs: u64) -> Option<Self> {
        // 9999-12-31T23:59:59Z.
        if secs > 253_402_300_799 {
            return None;
        }
        let days = (secs / 86_400) as i64;
        let rem = (secs % 86_400) as u32;
        let (year, month, day) = civil_from_days(days);
        if !(0..=9999).contains(&year) {
            return None;
        }
        let dt = DateTime {
            year: year as u16,
            month: month as u8,
            day: day as u8,
            hour: (rem / 3_600) as u8,
            min: ((rem % 3_600) / 60) as u8,
            sec: (rem % 60) as u8,
        };
        if dt.is_valid() {
            Some(dt)
        } else {
            None
        }
    }
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + if m <= 2 { 1 } else { 0 }, m as u32, d as u32)
}

/// Parsed facts needed by the chain validator. Deliberately small and `Copy`:
/// the validator must use one consistent view of a certificate's extensions,
/// not repeated independent scans that could disagree on duplicates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BasicConstraints {
    pub ca: bool,
    pub path_len: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyUsage {
    pub digital_signature: bool,
    pub key_cert_sign: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtendedKeyUsage {
    pub server_auth: bool,
    pub any: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExtensionFacts {
    pub basic_constraints: Option<BasicConstraints>,
    pub basic_constraints_critical: bool,
    pub key_usage: Option<KeyUsage>,
    pub extended_key_usage: Option<ExtendedKeyUsage>,
    pub san_present: bool,
    pub name_constraints: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtError {
    Malformed,
    DuplicateExtension,
    UnsupportedCriticalExtension,
}

pub struct Cert<'a> {
    pub raw: &'a [u8],
    /// Raw DER of the TBSCertificate, including its own tag+length header.
    /// These are the exact bytes the CA signed.
    pub tbs: &'a [u8],
    pub spki_alg: SpkiAlg,
    /// Ed25519: raw 32-byte public key. EC P-256: uncompressed point 0x04||X||Y.
    /// RSA: the DER of the RSAPublicKey SEQUENCE { modulus, publicExponent }.
    /// In every case this is the subjectPublicKey BIT STRING contents with the
    /// leading unused-bits byte stripped. Use `rsa_n_e()` to split RSA into n/e.
    pub spki_key: &'a [u8],
    pub not_before: DateTime,
    pub not_after: DateTime,
    pub sig_alg: SigAlg,
    /// signatureValue BIT STRING contents, unused-bits byte stripped.
    pub signature: &'a [u8],
    /// DER INTEGER contents of the certificate serialNumber (without tag/len).
    pub serial: &'a [u8],

    /// Raw DER of the issuer Name, the full TLV (tag+len+contents). These are the
    /// exact bytes that must equal a candidate issuer certificate's subject Name
    /// for the two to chain, so the comparison is a byte-for-byte DER match.
    pub issuer: &'a [u8],
    /// Raw DER of the subject Name, the full TLV. Compared against a child
    /// certificate's `issuer` when walking a chain.
    pub subject_raw: &'a [u8],

    // Internal borrowed regions kept for lazy field access.
    subject: &'a [u8],            // RDNSequence contents (inside the SEQUENCE)
    extensions: Option<&'a [u8]>, // Extensions SEQUENCE contents
}

/// Parse a single DER-encoded X.509 certificate. Returns `None` on any
/// malformed, short, or structurally inconsistent input.
pub fn parse_certificate(der: &[u8]) -> Option<Cert<'_>> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (tag, body, consumed) = read_tlv(der)?;
    if tag != TAG_SEQUENCE || consumed != der.len() {
        return None;
    }

    // tbsCertificate (capture full TLV including header).
    let (t_tbs, tbs_body, tbs_len) = read_tlv(body)?;
    if t_tbs != TAG_SEQUENCE {
        return None;
    }
    let tbs_full = body.get(..tbs_len)?;
    let after_tbs = body.get(tbs_len..)?;

    // signatureAlgorithm
    let (t_sa, sa_body, sa_len) = read_tlv(after_tbs)?;
    if t_sa != TAG_SEQUENCE {
        return None;
    }
    let after_sa = after_tbs.get(sa_len..)?;

    // signatureValue BIT STRING
    let (t_sv, sv_body, sv_consumed) = read_tlv(after_sa)?;
    if t_sv != TAG_BITSTRING || sv_consumed != after_sa.len() {
        return None;
    }
    let signature = bitstring_contents(sv_body)?;
    let sig_alg = parse_alg_oid_sig(sa_body);

    // ---- Walk TBSCertificate fields in order ----
    let mut rest = tbs_body;

    // [0] version (optional, explicit)
    if let Some((t, _, c)) = read_tlv(rest) {
        if t == TAG_CTX_0 {
            rest = rest.get(c..)?;
        }
    }
    // serialNumber INTEGER
    let (t_serial, serial, serial_len) = read_tlv(rest)?;
    if t_serial != TAG_INTEGER || serial.is_empty() {
        return None;
    }
    rest = rest.get(serial_len..)?;
    // inner signature AlgorithmIdentifier; must match the outer one.
    let (t_inner_sa, inner_sa, inner_sa_len) = read_tlv(rest)?;
    if t_inner_sa != TAG_SEQUENCE || inner_sa != sa_body {
        return None;
    }
    rest = rest.get(inner_sa_len..)?;
    // issuer Name (capture the full TLV for chain matching)
    let (t_iss, _, iss_len) = read_tlv(rest)?;
    if t_iss != TAG_SEQUENCE {
        return None;
    }
    let issuer = rest.get(..iss_len)?;
    rest = rest.get(iss_len..)?;

    // validity SEQUENCE { notBefore, notAfter }
    let (t_val, val_body, val_len) = read_tlv(rest)?;
    if t_val != TAG_SEQUENCE {
        return None;
    }
    let (t_nb, nb, nb_len) = read_tlv(val_body)?;
    let not_before = parse_time(t_nb, nb)?;
    let (t_na, na, _) = read_tlv(val_body.get(nb_len..)?)?;
    let not_after = parse_time(t_na, na)?;
    rest = rest.get(val_len..)?;

    // subject Name (RDNSequence)
    let (t_sub, subject, sub_len) = read_tlv(rest)?;
    if t_sub != TAG_SEQUENCE {
        return None;
    }
    let subject_raw = rest.get(..sub_len)?;
    rest = rest.get(sub_len..)?;

    // subjectPublicKeyInfo SEQUENCE { algorithm, subjectPublicKey }
    let (t_spki, spki_body, spki_len) = read_tlv(rest)?;
    if t_spki != TAG_SEQUENCE {
        return None;
    }
    let (t_alg, alg_body, alg_len) = read_tlv(spki_body)?;
    if t_alg != TAG_SEQUENCE {
        return None;
    }
    let (t_key, key_bits, _) = read_tlv(spki_body.get(alg_len..)?)?;
    if t_key != TAG_BITSTRING {
        return None;
    }
    let spki_key = bitstring_contents(key_bits)?;
    let spki_alg = parse_spki_alg(alg_body);
    rest = rest.get(spki_len..)?;

    // Optional [1] issuerUID, [2] subjectUID, [3] extensions.
    let mut extensions = None;
    let mut r = rest;
    while let Some((tag, content, consumed)) = read_tlv(r) {
        if tag == TAG_CTX_3 {
            // [3] explicit wraps a SEQUENCE OF Extension.
            if let Some((te, ext_seq, _)) = read_tlv(content) {
                if te == TAG_SEQUENCE {
                    extensions = Some(ext_seq);
                }
            }
        }
        r = match r.get(consumed..) {
            Some(x) => x,
            None => break,
        };
    }

    Some(Cert {
        raw: der,
        tbs: tbs_full,
        spki_alg,
        spki_key,
        not_before,
        not_after,
        sig_alg,
        signature,
        serial,
        issuer,
        subject_raw,
        subject,
        extensions,
    })
}

impl<'a> Cert<'a> {
    /// The commonName attribute value from the Subject RDNSequence, if present.
    pub fn subject_cn(&self) -> Option<&'a [u8]> {
        let mut r = self.subject;
        while let Some((tag, set_body, consumed)) = read_tlv(r) {
            if tag == TAG_SET {
                let mut a = set_body;
                while let Some((t_atv, atv, c_atv)) = read_tlv(a) {
                    if t_atv == TAG_SEQUENCE {
                        if let Some((t_oid, oid, oid_len)) = read_tlv(atv) {
                            if t_oid == TAG_OID && oid == OID_CN {
                                if let Some((_, val, _)) = read_tlv(atv.get(oid_len..)?) {
                                    return Some(val);
                                }
                            }
                        }
                    }
                    a = a.get(c_atv..)?;
                }
            }
            r = r.get(consumed..)?;
        }
        None
    }

    /// Invoke `f` with each dNSName in the SubjectAltName extension.
    pub fn for_each_san_dns(&self, f: impl FnMut(&[u8])) {
        self.for_each_san(TAG_SAN_DNS, f);
    }

    /// Invoke `f` with each SubjectAltName GeneralName whose context tag is
    /// `want_tag` (e.g. [2] dNSName = 0x82, [7] iPAddress = 0x87).
    fn for_each_san(&self, want_tag: u8, mut f: impl FnMut(&[u8])) {
        let exts = match self.extensions {
            Some(e) => e,
            None => return,
        };
        let mut r = exts;
        while let Some((tag, ext, consumed)) = read_tlv(r) {
            if tag == TAG_SEQUENCE {
                if let Some((t_oid, oid, oid_len)) = read_tlv(ext) {
                    if t_oid == TAG_OID && oid == OID_SAN {
                        if let Some(after) = ext.get(oid_len..) {
                            emit_san(after, want_tag, &mut f);
                        }
                    }
                }
            }
            r = match r.get(consumed..) {
                Some(x) => x,
                None => break,
            };
        }
    }

    /// True if `ip` (4-byte IPv4) matches an iPAddress SubjectAltName.
    pub fn matches_ip(&self, ip: &[u8; 4]) -> bool {
        let mut matched = false;
        self.for_each_san(TAG_SAN_IP, |name| {
            if name == ip {
                matched = true;
            }
        });
        matched
    }

    /// True if `host` matches a SAN dNSName (single leading `*.` wildcard
    /// matches exactly one label). Case-insensitive. The legacy subject-CN
    /// fallback is deliberately gone: a certificate without a dNSName SAN (or
    /// whose SAN does not match) is rejected for DNS names.
    pub fn matches_dns(&self, host: &str) -> bool {
        let host = host.as_bytes();
        let mut matched = false;
        self.for_each_san_dns(|name| {
            if dns_match(name, host) {
                matched = true;
            }
        });
        matched
    }

    /// For an RSA key, split `spki_key` (the RSAPublicKey SEQUENCE) into the
    /// raw modulus and exponent INTEGER contents. Leading 0x00 sign padding on
    /// the modulus is stripped. Returns `None` for non-RSA keys or bad DER.
    pub fn rsa_n_e(&self) -> Option<(&'a [u8], &'a [u8])> {
        if self.spki_alg != SpkiAlg::Rsa {
            return None;
        }
        let (t, seq, _) = read_tlv(self.spki_key)?;
        if t != TAG_SEQUENCE {
            return None;
        }
        let (t_n, n, n_len) = read_tlv(seq)?;
        if t_n != TAG_INTEGER {
            return None;
        }
        let (t_e, e, _) = read_tlv(seq.get(n_len..)?)?;
        if t_e != TAG_INTEGER {
            return None;
        }
        let n = if n.first() == Some(&0x00) {
            n.get(1..)?
        } else {
            n
        };
        Some((n, e))
    }

    /// Parse and validate all interesting extensions once, rejecting duplicate
    /// OIDs, malformed recognised extensions, and unknown critical extensions.
    /// The chain validator uses this facts snapshot for every policy decision.
    pub fn inspect_extensions(&self) -> Result<ExtensionFacts, ExtError> {
        let exts = match self.extensions {
            Some(e) => e,
            None => return Ok(ExtensionFacts::default()),
        };
        let mut facts = ExtensionFacts::default();
        let mut seen: [&[u8]; 64] = [&[]; 64];
        let mut nseen = 0usize;
        let mut rest = exts;
        while !rest.is_empty() {
            let (tag, ext, consumed) = read_tlv(rest).ok_or(ExtError::Malformed)?;
            if tag != TAG_SEQUENCE {
                return Err(ExtError::Malformed);
            }
            let (t_oid, oid, oid_len) = read_tlv(ext).ok_or(ExtError::Malformed)?;
            if t_oid != TAG_OID || oid.is_empty() {
                return Err(ExtError::Malformed);
            }
            for prev in seen.iter().take(nseen) {
                if *prev == oid {
                    return Err(ExtError::DuplicateExtension);
                }
            }
            if nseen == seen.len() {
                return Err(ExtError::Malformed);
            }
            seen[nseen] = oid;
            nseen += 1;

            let mut after = ext.get(oid_len..).ok_or(ExtError::Malformed)?;
            let mut critical = false;
            if let Some((t, val, c)) = read_tlv(after) {
                if t == TAG_BOOLEAN {
                    if val.len() != 1 || !(val[0] == 0x00 || val[0] == 0xFF) {
                        return Err(ExtError::Malformed);
                    }
                    critical = val[0] == 0xFF;
                    after = after.get(c..).ok_or(ExtError::Malformed)?;
                }
            }
            let (t_val, val, val_len) = read_tlv(after).ok_or(ExtError::Malformed)?;
            if t_val != TAG_OCTETSTRING || after.get(val_len..) != Some(&[]) {
                return Err(ExtError::Malformed);
            }

            match oid {
                x if x == OID_BASIC_CONSTRAINTS => {
                    let bc = parse_basic_constraints(val).ok_or(ExtError::Malformed)?;
                    facts.basic_constraints = Some(bc);
                    facts.basic_constraints_critical = critical;
                }
                x if x == OID_KEY_USAGE => {
                    facts.key_usage = Some(parse_key_usage(val).ok_or(ExtError::Malformed)?);
                }
                x if x == OID_EXT_KEY_USAGE => {
                    facts.extended_key_usage =
                        Some(parse_ext_key_usage(val).ok_or(ExtError::Malformed)?);
                }
                x if x == OID_SAN => {
                    validate_san(val).ok_or(ExtError::Malformed)?;
                    facts.san_present = true;
                }
                x if x == OID_NAME_CONSTRAINTS => {
                    parse_name_constraints(val).ok_or(ExtError::Malformed)?;
                    facts.name_constraints = true;
                }
                _ if critical => return Err(ExtError::UnsupportedCriticalExtension),
                _ => {}
            }
            rest = rest.get(consumed..).ok_or(ExtError::Malformed)?;
        }
        Ok(facts)
    }

    /// Raw nameConstraints extension value (the DER inside extnValue), if present.
    pub fn name_constraints_value(&self) -> Option<&'a [u8]> {
        let exts = self.extensions?;
        let mut r = exts;
        while let Some((tag, ext, consumed)) = read_tlv(r) {
            if tag == TAG_SEQUENCE {
                if let Some((t_oid, oid, oid_len)) = read_tlv(ext) {
                    if t_oid == TAG_OID && oid == OID_NAME_CONSTRAINTS {
                        if let Some(after) = ext.get(oid_len..) {
                            let mut value = None;
                            let mut q = after;
                            if let Some((tb, _, cb)) = read_tlv(q) {
                                if tb == TAG_BOOLEAN {
                                    q = q.get(cb..)?;
                                }
                            }
                            if let Some((t_val, val, _)) = read_tlv(q) {
                                if t_val == TAG_OCTETSTRING {
                                    value = Some(val);
                                }
                            }
                            if value.is_some() {
                                return value;
                            }
                        }
                    }
                }
            }
            r = r.get(consumed..)?;
        }
        None
    }

    /// True if every DNS/IP SubjectAltName satisfies a parsed nameConstraints
    /// value. The chain validator has already checked its syntax and only calls
    /// this for CAs whose constraints apply to this certificate.
    pub fn satisfies_name_constraints(&self, value: &[u8]) -> bool {
        let Some(nc) = parse_name_constraints(value) else {
            return false;
        };
        let mut ok = true;
        self.for_each_san_dns(|name| {
            if ok && !constraint_allows(&nc, TAG_SAN_DNS, name) {
                ok = false;
            }
        });
        self.for_each_san(TAG_SAN_IP, |name| {
            if ok && (name.len() != 4 || !constraint_allows(&nc, TAG_SAN_IP, name)) {
                ok = false;
            }
        });
        ok
    }

    /// The basicConstraints CA flag, derived from the strict extension view.
    pub fn is_ca(&self) -> bool {
        self.inspect_extensions()
            .ok()
            .and_then(|f| f.basic_constraints)
            .map(|b| b.ca)
            .unwrap_or(false)
    }

    /// The SEC1 uncompressed point (0x04 || X || Y, 65 bytes) for a P-256 key.
    pub fn ec_p256_point(&self) -> Option<&'a [u8]> {
        if self.spki_alg != SpkiAlg::EcP256 || self.spki_key.len() != 65 || self.spki_key[0] != 0x04
        {
            return None;
        }
        Some(self.spki_key)
    }

    /// The SEC1 uncompressed point (0x04 || X || Y, 97 bytes) for a P-384 key.
    pub fn ec_p384_point(&self) -> Option<&'a [u8]> {
        if self.spki_alg != SpkiAlg::EcP384 || self.spki_key.len() != 97 || self.spki_key[0] != 0x04
        {
            return None;
        }
        Some(self.spki_key)
    }

    /// The raw 32-byte public key for an Ed25519 certificate.
    pub fn ed25519_key(&self) -> Option<&'a [u8]> {
        if self.spki_alg != SpkiAlg::Ed25519 || self.spki_key.len() != 32 {
            return None;
        }
        Some(self.spki_key)
    }
}

// ---- SAN helper (kept out of the closure to satisfy the borrow checker) ----
fn emit_san(after_oid: &[u8], want_tag: u8, f: &mut impl FnMut(&[u8])) {
    let mut rest = after_oid;
    // optional critical BOOLEAN
    if let Some((tb, _, cb)) = read_tlv(rest) {
        if tb == TAG_BOOLEAN {
            rest = match rest.get(cb..) {
                Some(x) => x,
                None => return,
            };
        }
    }
    // extnValue OCTET STRING wrapping SEQUENCE OF GeneralName
    let octet = match read_tlv(rest) {
        Some((t, o, _)) if t == TAG_OCTETSTRING => o,
        _ => return,
    };
    let gnames = match read_tlv(octet) {
        Some((t, g, _)) if t == TAG_SEQUENCE => g,
        _ => return,
    };
    let mut g = gnames;
    while let Some((tg, name, cg)) = read_tlv(g) {
        if tg == want_tag {
            f(name);
        }
        g = match g.get(cg..) {
            Some(x) => x,
            None => break,
        };
    }
}

// ---- Extension value parsers ----------------------------------------------

fn parse_basic_constraints(val: &[u8]) -> Option<BasicConstraints> {
    let (tag, seq, consumed) = read_tlv(val)?;
    if tag != TAG_SEQUENCE || consumed != val.len() {
        return None;
    }
    let mut r = seq;
    let mut ca = false;
    if let Some((t, val, c)) = read_tlv(r) {
        if t == TAG_BOOLEAN {
            if val.len() != 1 || !(val[0] == 0x00 || val[0] == 0xFF) {
                return None;
            }
            ca = val[0] == 0xFF;
            r = r.get(c..)?;
        }
    }
    let mut path_len = None;
    if !r.is_empty() {
        let (t, val, c) = read_tlv(r)?;
        if t != TAG_INTEGER || c != r.len() || !ca || val.is_empty() {
            return None;
        }
        // DER positive INTEGER: no sign bit, no superfluous leading zero.
        if val[0] & 0x80 != 0 || (val.len() > 1 && val[0] == 0 && val[1] & 0x80 == 0) {
            return None;
        }
        let start = if val[0] == 0 { 1 } else { 0 };
        if val.len() - start > 2 {
            return None;
        }
        let mut n = 0u32;
        for &b in &val[start..] {
            n = (n << 8) | b as u32;
        }
        if n > u16::MAX as u32 {
            return None;
        }
        path_len = Some(n as u16);
    }
    Some(BasicConstraints { ca, path_len })
}

fn parse_key_usage(val: &[u8]) -> Option<KeyUsage> {
    let (tag, bits, consumed) = read_tlv(val)?;
    if tag != TAG_BITSTRING || consumed != val.len() || bits.is_empty() {
        return None;
    }
    let unused = bits[0] as usize;
    if unused > 7 || bits.len() == 1 && unused != 0 {
        return None;
    }
    let data = &bits[1..];
    if data.is_empty() {
        return None;
    }
    if unused > 0 && data.last().copied().unwrap_or(0) & ((1u8 << unused) - 1) != 0 {
        return None;
    }
    let bit = |i: usize| -> bool { i / 8 < data.len() && data[i / 8] & (0x80 >> (i % 8)) != 0 };
    Some(KeyUsage {
        digital_signature: bit(0),
        key_cert_sign: bit(5),
    })
}

fn parse_ext_key_usage(val: &[u8]) -> Option<ExtendedKeyUsage> {
    let (tag, seq, consumed) = read_tlv(val)?;
    if tag != TAG_SEQUENCE || consumed != val.len() {
        return None;
    }
    let mut r = seq;
    let mut server_auth = false;
    let mut any = false;
    while !r.is_empty() {
        let (t, oid, c) = read_tlv(r)?;
        if t != TAG_OID || oid.is_empty() {
            return None;
        }
        if oid == OID_SERVER_AUTH {
            server_auth = true;
        } else if oid == OID_ANY_EXT_KEY_USAGE {
            any = true;
        }
        r = r.get(c..)?;
    }
    Some(ExtendedKeyUsage { server_auth, any })
}

fn validate_san(val: &[u8]) -> Option<()> {
    let (tag, gnames, consumed) = read_tlv(val)?;
    if tag != TAG_SEQUENCE || consumed != val.len() {
        return None;
    }
    let mut g = gnames;
    while !g.is_empty() {
        let (_, _, c) = read_tlv(g)?;
        g = g.get(c..)?;
    }
    Some(())
}

// ---- NameConstraints -------------------------------------------------------

#[derive(Clone, Copy)]
struct NameSubtree<'a> {
    kind: u8,
    base: &'a [u8],
}

struct ParsedNameConstraints<'a> {
    permitted: [NameSubtree<'a>; 32],
    permitted_len: usize,
    excluded: [NameSubtree<'a>; 32],
    excluded_len: usize,
}

fn parse_subtrees<'a>(
    mut input: &'a [u8],
    out: &mut [NameSubtree<'a>; 32],
    len: &mut usize,
) -> Option<()> {
    while !input.is_empty() {
        let (tag, body, used) = read_tlv(input)?;
        if tag != TAG_SEQUENCE {
            return None;
        }
        let (kind, base, base_used) = read_tlv(body)?;
        if kind != TAG_SAN_DNS && kind != TAG_SAN_IP {
            return None;
        }
        if kind == TAG_SAN_IP && base.len() != 8 {
            return None;
        }
        if kind == TAG_SAN_DNS && base.is_empty() {
            return None;
        }
        let mut after = body.get(base_used..)?;
        while !after.is_empty() {
            let (t, value, consumed) = read_tlv(after)?;
            if t == 0x80 {
                if value.is_empty() || value.iter().any(|&b| b != 0) {
                    return None;
                }
            } else {
                return None;
            }
            after = after.get(consumed..)?;
        }
        if *len >= out.len() {
            return None;
        }
        out[*len] = NameSubtree { kind, base };
        *len += 1;
        input = input.get(used..)?;
    }
    if *len == 0 {
        return None;
    }
    Some(())
}

fn parse_name_constraints(value: &[u8]) -> Option<ParsedNameConstraints<'_>> {
    let (tag, body, used) = read_tlv(value)?;
    if tag != TAG_SEQUENCE || used != value.len() {
        return None;
    }
    let mut nc = ParsedNameConstraints {
        permitted: [NameSubtree { kind: 0, base: &[] }; 32],
        permitted_len: 0,
        excluded: [NameSubtree { kind: 0, base: &[] }; 32],
        excluded_len: 0,
    };
    let mut p = 0usize;
    while p < body.len() {
        let (t, content, n) = read_tlv(body.get(p..)?)?;
        p = p.checked_add(n)?;
        match t {
            0xA0 if nc.permitted_len == 0 => {
                parse_subtrees(content, &mut nc.permitted, &mut nc.permitted_len)?;
            }
            0xA1 if nc.excluded_len == 0 => {
                parse_subtrees(content, &mut nc.excluded, &mut nc.excluded_len)?;
            }
            _ => return None,
        }
    }
    if nc.permitted_len == 0 && nc.excluded_len == 0 {
        return None;
    }
    Some(nc)
}

fn constraint_subtree_matches(kind: u8, base: &[u8], name: &[u8]) -> bool {
    if kind == TAG_SAN_IP {
        if base.len() != 8 || name.len() != 4 {
            return false;
        }
        let mut i = 0;
        while i < 4 {
            if name[i] & base[4 + i] != base[i] & base[4 + i] {
                return false;
            }
            i += 1;
        }
        return true;
    }
    if kind != TAG_SAN_DNS || base.is_empty() || name.is_empty() {
        return false;
    }
    let leading_dot = base[0] == b'.';
    let suffix = if leading_dot { &base[1..] } else { base };
    if suffix.is_empty() || name.len() < suffix.len() {
        return false;
    }
    let off = name.len() - suffix.len();
    if !name[off..].eq_ignore_ascii_case(suffix) {
        return false;
    }
    if off > 0 && name[off - 1] != b'.' {
        return false;
    }
    !(leading_dot && off == 0)
}

fn constraint_allows(nc: &ParsedNameConstraints<'_>, kind: u8, name: &[u8]) -> bool {
    for subtree in nc.excluded.iter().take(nc.excluded_len) {
        if subtree.kind == kind && constraint_subtree_matches(kind, subtree.base, name) {
            return false;
        }
    }
    let mut any_permitted = false;
    let mut matched = false;
    for subtree in nc.permitted.iter().take(nc.permitted_len) {
        if subtree.kind == kind {
            any_permitted = true;
            if constraint_subtree_matches(kind, subtree.base, name) {
                matched = true;
            }
        }
    }
    !any_permitted || matched
}

// ---- DER reader -----------------------------------------------------------

/// Read one definite-length TLV at the start of `input`.
/// Returns (tag, content, total_bytes_consumed). Rejects indefinite form and
/// lengths that overrun the buffer. Never panics.
fn read_tlv(input: &[u8]) -> Option<(u8, &[u8], usize)> {
    let tag = *input.first()?;
    let first = *input.get(1)?;
    let (len, hdr) = if first & 0x80 == 0 {
        (first as usize, 2)
    } else {
        let num = (first & 0x7f) as usize;
        if num == 0 || num > 4 {
            return None; // indefinite form or absurdly long
        }
        let mut l: usize = 0;
        for i in 0..num {
            l = (l << 8) | (*input.get(2 + i)? as usize);
        }
        (l, 2 + num)
    };
    let end = hdr.checked_add(len)?;
    let content = input.get(hdr..end)?;
    Some((tag, content, end))
}

/// Skip exactly one TLV, returning the remaining slice after it.
fn skip_one(input: &[u8]) -> Option<&[u8]> {
    let (_, _, consumed) = read_tlv(input)?;
    input.get(consumed..)
}

/// BIT STRING contents minus the leading unused-bits count byte.
fn bitstring_contents(bs: &[u8]) -> Option<&[u8]> {
    let (&unused, rest) = bs.split_first()?;
    if unused != 0 {
        return None; // keys and signatures are byte-aligned
    }
    Some(rest)
}

// ---- Algorithm mapping ----------------------------------------------------

fn parse_spki_alg(alg_body: &[u8]) -> SpkiAlg {
    let (t_oid, oid, oid_len) = match read_tlv(alg_body) {
        Some(v) => v,
        None => return SpkiAlg::Other,
    };
    if t_oid != TAG_OID {
        return SpkiAlg::Other;
    }
    if oid == OID_ED25519 {
        SpkiAlg::Ed25519
    } else if oid == OID_RSA {
        SpkiAlg::Rsa
    } else if oid == OID_EC_PUBKEY {
        match alg_body.get(oid_len..).and_then(read_tlv) {
            Some((t, curve, _)) if t == TAG_OID && curve == OID_P256 => SpkiAlg::EcP256,
            Some((t, curve, _)) if t == TAG_OID && curve == OID_P384 => SpkiAlg::EcP384,
            _ => SpkiAlg::Other,
        }
    } else {
        SpkiAlg::Other
    }
}

pub(crate) fn parse_alg_oid_sig(alg_body: &[u8]) -> SigAlg {
    let Some((tag, oid, used)) = read_tlv(alg_body) else {
        return SigAlg::Other;
    };
    if tag != TAG_OID {
        return SigAlg::Other;
    }
    let params = alg_body.get(used..).unwrap_or(&[]);
    let null = params == [0x05, 0x00];
    match oid {
        // RFC 8410 / RFC 5758: Ed25519 and ECDSA signatures have no parameters.
        x if x == OID_ED25519 && params.is_empty() => SigAlg::Ed25519,
        x if x == OID_ECDSA_SHA256 && params.is_empty() => SigAlg::EcdsaP256Sha256,
        x if x == OID_ECDSA_SHA384 && params.is_empty() => SigAlg::EcdsaP384Sha384,
        // RFC 4055: RSA PKCS#1 v1.5 SHA-256 normally carries NULL; accept the
        // common parameter-less form but no other AlgorithmIdentifier shape.
        x if x == OID_SHA256_RSA && (params.is_empty() || null) => SigAlg::RsaPkcs1Sha256,
        // RSA-PSS needs strict RSASSA-PSS parameter validation (hash, MGF1,
        // salt length, trailer) before this profile should accept it. Until then
        // it stays unsupported even though SHA-256 PSS primitives exist.
        x if x == OID_RSA_PSS => SigAlg::Other,
        _ => SigAlg::Other,
    }
}

// ---- Time parsing ---------------------------------------------------------

fn two(b: &[u8], i: usize) -> Option<u16> {
    let hi = *b.get(i)?;
    let lo = *b.get(i + 1)?;
    if !hi.is_ascii_digit() || !lo.is_ascii_digit() {
        return None;
    }
    Some((hi - b'0') as u16 * 10 + (lo - b'0') as u16)
}

pub fn parse_generalized_time(s: &[u8]) -> Option<DateTime> {
    parse_time(TAG_GENTIME, s)
}

fn parse_time(tag: u8, s: &[u8]) -> Option<DateTime> {
    match tag {
        TAG_UTCTIME => {
            // YYMMDDHHMMSSZ
            if s.len() != 13 || s[12] != b'Z' || !s[..12].iter().all(u8::is_ascii_digit) {
                return None;
            }
            let yy = two(s, 0)?;
            let year = if yy < 50 { 2000 + yy } else { 1900 + yy };
            build_dt(year, s, 2)
        }
        TAG_GENTIME => {
            // YYYYMMDDHHMMSSZ
            if s.len() != 15 || s[14] != b'Z' || !s[..14].iter().all(u8::is_ascii_digit) {
                return None;
            }
            let year = two(s, 0)? * 100 + two(s, 2)?;
            build_dt(year, s, 4)
        }
        _ => None,
    }
}

fn build_dt(year: u16, s: &[u8], off: usize) -> Option<DateTime> {
    let dt = DateTime {
        year,
        month: two(s, off)? as u8,
        day: two(s, off + 2)? as u8,
        hour: two(s, off + 4)? as u8,
        min: two(s, off + 6)? as u8,
        sec: two(s, off + 8)? as u8,
    };
    if dt.is_valid() {
        Some(dt)
    } else {
        None
    }
}

// ---- DNS name matching ----------------------------------------------------

fn eq_ci(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn dns_match(pattern: &[u8], host: &[u8]) -> bool {
    if let Some(suffix) = pattern.strip_prefix(b"*") {
        // suffix begins with '.', e.g. ".example.com"
        if suffix.first() != Some(&b'.') {
            return false;
        }
        let dot = match host.iter().position(|&c| c == b'.') {
            Some(d) => d,
            None => return false,
        };
        if dot == 0 {
            return false; // empty leading label
        }
        let rest = &host[dot..]; // includes the dot
        return eq_ci(rest, suffix);
    }
    eq_ci(pattern, host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    const LEAF: &[u8] = include_bytes!("../../logic/testdata/leaf.der");
    const INT: &[u8] = include_bytes!("../../logic/testdata/int.der");

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else if body.len() < 256 {
            out.push(0x81);
            out.push(body.len() as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
        let mut inner = tlv(0x06, oid);
        if critical {
            inner.extend_from_slice(&tlv(0x01, &[0xff]));
        }
        inner.extend_from_slice(&tlv(0x04, value));
        tlv(0x30, &inner)
    }

    fn cert_with_extensions(exts: &[u8]) -> Cert<'_> {
        Cert {
            raw: &[],
            tbs: &[],
            spki_alg: SpkiAlg::Other,
            spki_key: &[],
            not_before: DateTime {
                year: 2026,
                month: 1,
                day: 1,
                hour: 0,
                min: 0,
                sec: 0,
            },
            not_after: DateTime {
                year: 2126,
                month: 1,
                day: 1,
                hour: 0,
                min: 0,
                sec: 0,
            },
            sig_alg: SigAlg::Other,
            signature: &[],
            serial: &[],
            issuer: &[],
            subject_raw: &[],
            subject: &[],
            extensions: Some(exts),
        }
    }

    #[test]
    fn unix_time_conversions_match_known_boundaries() {
        let cases = [
            (0u64, 1970u16, 1u8, 1u8),
            (951_782_400, 2000, 2, 29),
            (2_147_483_648, 2038, 1, 19),
            (4_107_542_399, 2100, 2, 28),
            (4_107_542_400, 2100, 3, 1),
            (4_294_967_295, 2106, 2, 7),
        ];
        for (secs, y, m, d) in cases {
            let dt = DateTime::from_unix(secs).unwrap();
            assert_eq!((dt.year, dt.month, dt.day), (y, m, d));
            assert_eq!(dt.to_unix(), Some(secs));
        }
        assert_eq!(
            DateTime::from_unix(951_782_400).unwrap(),
            DateTime {
                year: 2000,
                month: 2,
                day: 29,
                hour: 0,
                min: 0,
                sec: 0
            }
        );
        assert!(!DateTime {
            year: 2100,
            month: 2,
            day: 29,
            hour: 0,
            min: 0,
            sec: 0
        }
        .is_valid());
        assert!(DateTime {
            year: 2000,
            month: 2,
            day: 29,
            hour: 0,
            min: 0,
            sec: 0
        }
        .is_valid());
    }

    #[test]
    fn x509_time_requires_exact_forms_and_valid_calendar_dates() {
        let utc = parse_time(TAG_UTCTIME, b"491231235959Z").unwrap();
        assert_eq!(utc.year, 2049);
        let utc = parse_time(TAG_UTCTIME, b"500101000000Z").unwrap();
        assert_eq!(utc.year, 1950);
        let gen = parse_time(TAG_GENTIME, b"20480229000000Z").unwrap();
        assert_eq!(gen.year, 2048);
        assert!(parse_time(TAG_UTCTIME, b"500101000000").is_none());
        assert!(parse_time(TAG_UTCTIME, b"500101000000Zx").is_none());
        assert!(parse_time(TAG_UTCTIME, b"500230000000Z").is_none());
        assert!(parse_time(TAG_UTCTIME, b"500101240000Z").is_none());
        assert!(parse_time(TAG_UTCTIME, b"50010100000aZ").is_none());
    }

    #[test]
    fn extension_facts_expose_key_usage_eku_and_criticality() {
        let leaf = parse_certificate(LEAF).unwrap();
        let f = leaf.inspect_extensions().unwrap();
        assert_eq!(f.basic_constraints.unwrap().ca, false);
        assert!(f.key_usage.unwrap().digital_signature);
        assert!(f.extended_key_usage.unwrap().server_auth);
        assert!(f.san_present);

        let int = parse_certificate(INT).unwrap();
        let f = int.inspect_extensions().unwrap();
        assert!(f.basic_constraints.unwrap().ca);
        assert!(f.basic_constraints_critical);
        assert!(f.key_usage.unwrap().key_cert_sign);
        assert!(f.extended_key_usage.is_none());
    }

    #[test]
    fn duplicate_and_unknown_critical_extensions_are_rejected() {
        let unknown_oid = &[0x2a, 0x03, 0x04, 0x05];
        let critical = extension(unknown_oid, true, &tlv(0x05, &[]));
        assert_eq!(
            cert_with_extensions(&critical).inspect_extensions(),
            Err(ExtError::UnsupportedCriticalExtension)
        );
        let noncritical = extension(unknown_oid, false, &tlv(0x05, &[]));
        assert!(cert_with_extensions(&noncritical)
            .inspect_extensions()
            .is_ok());
        let mut duplicate = extension(unknown_oid, false, &tlv(0x05, &[]));
        duplicate.extend_from_slice(&extension(unknown_oid, false, &tlv(0x05, &[])));
        assert_eq!(
            cert_with_extensions(&duplicate).inspect_extensions(),
            Err(ExtError::DuplicateExtension)
        );
    }

    #[test]
    fn cn_fallback_is_gone_for_a_sanless_cert() {
        let int = parse_certificate(INT).unwrap();
        assert!(!int.matches_dns("Aurora Test Intermediate CA"));
    }

    #[test]
    fn signature_algorithm_parameters_are_strict() {
        let ecdsa = hex("06082a8648ce3d040302");
        assert_eq!(parse_alg_oid_sig(&ecdsa), SigAlg::EcdsaP256Sha256);
        assert_eq!(parse_alg_oid_sig(&hex("06082a8648ce3d0403020500")), SigAlg::Other);
        assert_eq!(
            parse_alg_oid_sig(&hex("06082a8648ce3d0403023003020105")),
            SigAlg::Other
        );
        let ed = hex("06032b6570");
        assert_eq!(parse_alg_oid_sig(&ed), SigAlg::Ed25519);
        assert_eq!(parse_alg_oid_sig(&hex("06032b65700500")), SigAlg::Other);
        let rsa = hex("06092a864886f70d01010b");
        assert_eq!(parse_alg_oid_sig(&rsa), SigAlg::RsaPkcs1Sha256);
        assert_eq!(parse_alg_oid_sig(&hex("06092a864886f70d01010b0500")), SigAlg::RsaPkcs1Sha256);
        assert_eq!(
            parse_alg_oid_sig(&hex("06092a864886f70d01010b3003020105")),
            SigAlg::Other
        );
        assert_eq!(
            parse_alg_oid_sig(&hex("06092a864886f70d01010a3026020100")),
            SigAlg::Other
        );
    }

    #[test]
    fn name_constraint_subtree_matching_handles_boundaries_and_masks() {
        assert!(constraint_subtree_matches(TAG_SAN_DNS, b"example.com", b"example.com"));
        assert!(constraint_subtree_matches(TAG_SAN_DNS, b"example.com", b"www.example.com"));
        assert!(!constraint_subtree_matches(TAG_SAN_DNS, b"example.com", b"badexample.com"));
        assert!(!constraint_subtree_matches(TAG_SAN_DNS, b".example.com", b"example.com"));
        assert!(constraint_subtree_matches(TAG_SAN_DNS, b".example.com", b"www.example.com"));
        assert!(!constraint_subtree_matches(TAG_SAN_DNS, b".example.com", b"badexample.com"));
        let cidr = [10, 0, 2, 0, 255, 255, 255, 0];
        assert!(constraint_subtree_matches(TAG_SAN_IP, &cidr, &[10, 0, 2, 2]));
        assert!(!constraint_subtree_matches(TAG_SAN_IP, &cidr, &[10, 0, 3, 2]));
    }

}
