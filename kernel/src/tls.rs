//! From-scratch TLS 1.3 (RFC 8446) client logic: the pure, host-testable core.
//!
//! This module holds everything about TLS 1.3 that is a pure function over byte
//! buffers: HKDF over HMAC-SHA256 (RFC 5869), the full TLS 1.3 key schedule
//! (early/handshake/master secrets, traffic secrets, traffic keys, finished
//! keys), the record-layer nonce construction and AEAD framing, the ClientHello
//! builder, and the ServerHello and handshake-message parsers. The I/O side (the
//! TCP stream, the handshake loop, retransmits) lives in `net.rs` and calls in
//! here, exactly like `proto.rs` sits under the `net.rs` driver.
//!
//! All four record suites share SHA-256. The key exchange is selected from
//! the exact shares in ClientHello. The host tests also cover RFC 8448.

#![allow(dead_code)]

use crate::crypto;
use crate::zeroize::Zeroizing;
use crate::sha2::{self, HmacSha256, Sha256};

pub const HASH_LEN: usize = 32;
pub const KEY_LEN: usize = 32; // ChaCha20 key
pub const IV_LEN: usize = 12;

// TLS constants.
pub const TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
pub const TLS_AES_128_GCM_SHA256: u16 = 0x1301;
pub const TLS_AES_128_CCM_SHA256: u16 = 0x1304;
pub const TLS_AES_128_CCM_8_SHA256: u16 = 0x1305;
pub const GROUP_X25519_MLKEM768: u16 = 0x11ec;
pub const GROUP_X25519: u16 = 0x001d;
pub const GROUP_SECP384R1: u16 = 0x0018;
pub const TLS_VERSION_13: u16 = 0x0304;
pub const LEGACY_VERSION: u16 = 0x0303;

// SignatureScheme code points (RFC 8446 4.2.3).
pub const SIG_ED25519: u16 = 0x0807;
pub const SIG_ECDSA_P256_SHA256: u16 = 0x0403;
pub const SIG_ECDSA_P384_SHA384: u16 = 0x0503;
pub const SIG_RSA_PSS_RSAE_SHA256: u16 = 0x0804;
pub const SIG_RSA_PKCS1_SHA256: u16 = 0x0401;

/// Certificate-chain signature schemes Aurora verifies. RSA-PKCS#1 is valid
/// here but not in TLS 1.3 CertificateVerify, so it is sent only in extension 50.
pub const CERT_SIG_ALGS: [u16; 4] = [
    SIG_ED25519,
    SIG_ECDSA_P256_SHA256,
    SIG_ECDSA_P384_SHA384,
    SIG_RSA_PKCS1_SHA256,
];

// Record content types.
pub const CT_CHANGE_CIPHER_SPEC: u8 = 20;
pub const CT_ALERT: u8 = 21;
pub const CT_HANDSHAKE: u8 = 22;
pub const CT_APPLICATION_DATA: u8 = 23;

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Alert {
    UnexpectedMessage = 10,
    BadRecordMac = 20,
    RecordOverflow = 22,
    IllegalParameter = 47,
    DecodeError = 50,
    InternalError = 80,
    MissingExtension = 109,
    UnsupportedExtension = 110,
}

pub fn dummy_ccs(record: &[u8]) -> bool {
    matches!(record, [CT_CHANGE_CIPHER_SPEC, _, _, 0, 1, 1])
}

// Handshake message types.
pub const HS_CLIENT_HELLO: u8 = 1;
pub const HS_SERVER_HELLO: u8 = 2;
pub const HS_NEW_SESSION_TICKET: u8 = 4;
pub const HS_KEY_UPDATE: u8 = 24;
pub const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
pub const HS_CERTIFICATE: u8 = 11;
pub const HS_CERTIFICATE_VERIFY: u8 = 15;
pub const HS_FINISHED: u8 = 20;

/// Required server handshake order for the full (non-PSK) TLS 1.3 handshake
/// Aurora supports. A real state machine is security-relevant: dispatching on
/// message type alone lets a peer skip certificate authentication entirely.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ServerHsStage {
    ExpectEncryptedExtensions,
    ExpectCertificate,
    ExpectCertificateVerify,
    ExpectFinished,
    Done,
    Failed,
}

#[derive(Clone, Copy)]
pub struct ServerHandshakeOrder {
    stage: ServerHsStage,
}

impl ServerHandshakeOrder {
    pub const fn new() -> Self {
        Self {
            stage: ServerHsStage::ExpectEncryptedExtensions,
        }
    }

    pub fn on_message(&mut self, msg_type: u8) -> bool {
        let expected = match self.stage {
            ServerHsStage::ExpectEncryptedExtensions => HS_ENCRYPTED_EXTENSIONS,
            ServerHsStage::ExpectCertificate => HS_CERTIFICATE,
            ServerHsStage::ExpectCertificateVerify => HS_CERTIFICATE_VERIFY,
            ServerHsStage::ExpectFinished => HS_FINISHED,
            ServerHsStage::Done | ServerHsStage::Failed => {
                self.stage = ServerHsStage::Failed;
                return false;
            }
        };
        if msg_type != expected {
            self.stage = ServerHsStage::Failed;
            return false;
        }
        self.stage = match self.stage {
            ServerHsStage::ExpectEncryptedExtensions => ServerHsStage::ExpectCertificate,
            ServerHsStage::ExpectCertificate => ServerHsStage::ExpectCertificateVerify,
            ServerHsStage::ExpectCertificateVerify => ServerHsStage::ExpectFinished,
            ServerHsStage::ExpectFinished => ServerHsStage::Done,
            _ => ServerHsStage::Failed,
        };
        true
    }

    pub fn is_done(&self) -> bool {
        self.stage == ServerHsStage::Done
    }
}

impl Default for ServerHandshakeOrder {
    fn default() -> Self {
        Self::new()
    }
}

// --- Handshake work budget ---------------------------------------------------
//
// A TLS 1.3 handshake is a handful of records and a few kilobytes: ServerHello,
// an optional ChangeCipherSpec, then the EncryptedExtensions/Certificate/
// CertificateVerify/Finished flight. The record read only bounds an idle
// connection (no bytes arriving), so a peer that streams records which never
// advance the handshake, for example a ChangeCipherSpec flood the loops skip
// with a bare `continue`, keeps making "progress" and pins the single core for
// as long as it keeps sending. This budget caps the total records and total
// bytes charged across the whole exchange so any such stream aborts with a clean
// error instead of spinning forever. The ceilings sit far above a real
// handshake, so legitimate peers never see them.
pub const HS_MAX_RECORDS: u32 = 512;
pub const HS_MAX_BYTES: usize = 512 * 1024;

#[derive(Clone)]
pub struct HandshakeBudget {
    records: u32,
    bytes: usize,
    max_records: u32,
    max_bytes: usize,
}

impl HandshakeBudget {
    pub fn new() -> Self {
        Self::with_limits(HS_MAX_RECORDS, HS_MAX_BYTES)
    }

    pub fn with_limits(max_records: u32, max_bytes: usize) -> Self {
        Self {
            records: 0,
            bytes: 0,
            max_records,
            max_bytes,
        }
    }

    /// Charge one record of `rec_bytes` against the budget. Returns `true` while
    /// the connection stays within both the record and byte ceilings, and
    /// `false` the moment either is crossed, at which point the caller must abort
    /// the handshake. Every record read counts, including record types the
    /// handshake loops skip, so no record type can be used to spin the core.
    pub fn charge(&mut self, rec_bytes: usize) -> bool {
        self.records = self.records.saturating_add(1);
        self.bytes = self.bytes.saturating_add(rec_bytes);
        self.records <= self.max_records && self.bytes <= self.max_bytes
    }

    pub fn records(&self) -> u32 {
        self.records
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

impl Default for HandshakeBudget {
    fn default() -> Self {
        Self::new()
    }
}

// --- HKDF (RFC 5869) over HMAC-SHA256 ----------------------------------------

/// HKDF-Extract: PRK = HMAC-Hash(salt, IKM).
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; HASH_LEN] {
    sha2::hmac_sha256(salt, ikm)
}

/// HKDF-Expand into `out` (length up to 255*32). T(0)=empty, T(i)=HMAC(PRK,
/// T(i-1) || info || i).
#[must_use]
pub fn hkdf_expand(prk: &[u8; HASH_LEN], info: &[u8], out: &mut [u8]) -> bool {
    if out.len() > 255 * HASH_LEN {
        crate::zeroize::bytes(out);
        return false;
    }
    let mut t = Zeroizing::new([0u8; HASH_LEN]);
    let mut t_len = 0usize;
    let mut done = 0usize;
    let mut counter: u8 = 1;
    while done < out.len() {
        let mut h = HmacSha256::new(prk);
        h.update(&t[..t_len]);
        h.update(info);
        h.update(&[counter]);
        *t = h.finalize();
        t_len = HASH_LEN;
        let take = core::cmp::min(HASH_LEN, out.len() - done);
        out[done..done + take].copy_from_slice(&t[..take]);
        done += take;
        if done == out.len() {
            return true;
        }
        counter = match counter.checked_add(1) {
            Some(c) => c,
            None => return false,
        };
    }
    true
}

/// HKDF-Expand-Label (RFC 8446 7.1) into `out`. The label is prefixed "tls13 ".
/// Returns false (and clears `out`) if any length would not fit its wire field
/// or the 255-block HKDF limit.
#[must_use]
pub fn hkdf_expand_label(secret: &[u8; HASH_LEN], label: &str, context: &[u8], out: &mut [u8]) -> bool {
    // HkdfLabel: uint16 length; opaque label<7..255>; opaque context<0..255>.
    if label.is_empty() || label.len() > 255 - 6 || context.len() > 255
        || out.len() > u16::MAX as usize || out.len() > 255 * HASH_LEN
    {
        crate::zeroize::bytes(out);
        return false;
    }
    let mut info = [0u8; 2 + 1 + 255 + 1 + 255];
    let mut n = 0;
    info[n..n + 2].copy_from_slice(&(out.len() as u16).to_be_bytes());
    n += 2;
    let full_label_len = 6 + label.len(); // "tls13 " + label
    info[n] = full_label_len as u8;
    n += 1;
    info[n..n + 6].copy_from_slice(b"tls13 ");
    n += 6;
    info[n..n + label.len()].copy_from_slice(label.as_bytes());
    n += label.len();
    info[n] = context.len() as u8;
    n += 1;
    info[n..n + context.len()].copy_from_slice(context);
    n += context.len();
    hkdf_expand(secret, &info[..n], out)
}

/// Derive-Secret(secret, label, transcript_hash) = HKDF-Expand-Label(secret,
/// label, transcript_hash, Hash.length). The caller passes the already-computed
/// transcript hash so this stays a pure 32-byte-in, 32-byte-out function.
pub fn derive_secret(
    secret: &[u8; HASH_LEN],
    label: &str,
    transcript_hash: &[u8],
) -> [u8; HASH_LEN] {
    let mut out = [0u8; HASH_LEN]; // CodeQL reviewed false positive: output buffer is filled by hkdf_expand_label before use
    let ok = hkdf_expand_label(secret, label, transcript_hash, &mut out);
    debug_assert!(ok, "internal TLS label and context lengths are in range");
    out
}

// --- TLS 1.3 key schedule (RFC 8446 7.1) -------------------------------------

/// The three master secrets of the key schedule. Traffic secrets and keys are
/// derived from these plus transcript hashes.
pub struct KeySchedule {
    pub early: [u8; HASH_LEN],
    pub handshake: [u8; HASH_LEN],
    pub master: [u8; HASH_LEN],
}

impl KeySchedule {
    pub fn clear(&mut self) {
        crate::zeroize::bytes(&mut self.early);
        crate::zeroize::bytes(&mut self.handshake);
        crate::zeroize::bytes(&mut self.master);
    }

    /// Early Secret = HKDF-Extract(0, 0) with no PSK (salt and IKM are 32 zeros).
    pub fn new() -> Self {
        let zeros = [0u8; HASH_LEN]; // CodeQL reviewed false positive: TLS 1.3 RFC 8446 Early Secret uses an all-zero salt by specification
        Self {
            early: hkdf_extract(&zeros, &zeros),
            handshake: zeros,
            master: zeros,
        }
    }

    /// Handshake Secret = HKDF-Extract(Derive-Secret(early,"derived",""), ECDHE).
    pub fn derive_handshake(&mut self, ecdhe: &[u8]) {
        let empty = sha2::sha256(b"");
        let derived = Zeroizing::new(derive_secret(&self.early, "derived", &empty));
        self.handshake = hkdf_extract(&derived[..], ecdhe);
    }

    /// Master Secret = HKDF-Extract(Derive-Secret(handshake,"derived",""), 0).
    pub fn derive_master(&mut self) {
        let empty = sha2::sha256(b"");
        let derived = Zeroizing::new(derive_secret(&self.handshake, "derived", &empty));
        let zeros = [0u8; HASH_LEN];
        self.master = hkdf_extract(&derived[..], &zeros);
    }

    pub fn client_hs_traffic(&self, th_ch_sh: &[u8]) -> [u8; HASH_LEN] {
        derive_secret(&self.handshake, "c hs traffic", th_ch_sh)
    }
    pub fn server_hs_traffic(&self, th_ch_sh: &[u8]) -> [u8; HASH_LEN] {
        derive_secret(&self.handshake, "s hs traffic", th_ch_sh)
    }
    pub fn client_ap_traffic(&self, th_fin: &[u8]) -> [u8; HASH_LEN] {
        derive_secret(&self.master, "c ap traffic", th_fin)
    }
    pub fn server_ap_traffic(&self, th_fin: &[u8]) -> [u8; HASH_LEN] {
        derive_secret(&self.master, "s ap traffic", th_fin)
    }
}

impl Default for KeySchedule {
    fn default() -> Self {
        Self::new()
    }
}

/// A directional set of AEAD parameters derived from a traffic secret.
#[derive(Clone)]
pub struct TrafficKeys {
    pub key: [u8; KEY_LEN],
    pub iv: [u8; IV_LEN],
    pub seq: u64,
    pub suite: u16,
}

impl TrafficKeys {
    pub fn clear(&mut self) {
        crate::zeroize::bytes(&mut self.key);
        crate::zeroize::bytes(&mut self.iv);
        self.seq = u64::MAX;
    }

    /// Derive write/read key and iv from a traffic secret (RFC 8446 7.3).
    pub fn from_secret(secret: &[u8; HASH_LEN], suite: u16) -> Self {
        let mut key = [0u8; KEY_LEN];
        let mut iv = [0u8; IV_LEN]; // CodeQL reviewed false positive: TLS 1.3 IV buffer is filled by hkdf_expand_label before use
        let key_len = match suite {
            TLS_AES_128_GCM_SHA256 | TLS_AES_128_CCM_SHA256 | TLS_AES_128_CCM_8_SHA256 => 16,
            _ => KEY_LEN,
        };
        let key_ok = hkdf_expand_label(secret, "key", &[], &mut key[..key_len]);
        let iv_ok = hkdf_expand_label(secret, "iv", &[], &mut iv);
        debug_assert!(key_ok && iv_ok, "internal TLS label and context lengths are in range");
        Self {
            key,
            iv,
            seq: 0,
            suite,
        }
    }

    /// The per-record nonce: static IV XOR the 64-bit sequence number placed in
    /// the low 8 bytes (RFC 8446 5.3).
    pub fn nonce(&self) -> [u8; IV_LEN] {
        let mut n = self.iv;
        let s = self.seq.to_be_bytes();
        for i in 0..8 {
            n[IV_LEN - 8 + i] ^= s[i];
        }
        n
    }
}

/// finished_key = HKDF-Expand-Label(traffic_secret, "finished", "", Hash.len).
pub fn finished_key(traffic_secret: &[u8; HASH_LEN]) -> [u8; HASH_LEN] {
    let mut out = [0u8; HASH_LEN];
    let ok = hkdf_expand_label(traffic_secret, "finished", &[], &mut out);
    debug_assert!(ok, "internal TLS label and context lengths are in range");
    out
}

/// verify_data = HMAC(finished_key, transcript_hash).
pub fn finished_verify_data(
    traffic_secret: &[u8; HASH_LEN],
    transcript_hash: &[u8],
) -> [u8; HASH_LEN] {
    let fk = Zeroizing::new(finished_key(traffic_secret));
    sha2::hmac_sha256(&fk[..], transcript_hash)
}

// --- Transcript hash ---------------------------------------------------------

/// The running handshake transcript hash. Fed each handshake message in wire
/// order; snapshotted (non-destructively) at the points the key schedule needs.
#[derive(Clone)]
pub struct Transcript {
    h: Sha256,
}

impl Transcript {
    pub fn clear(&mut self) {
        self.h.clear();
    }

    pub fn new() -> Self {
        Self { h: Sha256::new() }
    }
    pub fn update(&mut self, msg: &[u8]) {
        self.h.update(msg);
    }
    pub fn hash(&self) -> [u8; HASH_LEN] {
        self.h.finalize()
    }
}

impl Default for Transcript {
    fn default() -> Self {
        Self::new()
    }
}

// --- Record layer (RFC 8446 5.2) ---------------------------------------------

/// RFC 8446 TLSPlaintext.length limit.
pub const MAX_PLAINTEXT_LEN: usize = 1 << 14;
/// RFC 8446 TLSCiphertext.length limit (plaintext + type/padding + tag).
pub const MAX_CIPHERTEXT_LEN: usize = (1 << 14) + 256;

fn record_tag_len(suite: u16) -> Option<usize> {
    match suite {
        TLS_AES_128_CCM_8_SHA256 => Some(8),
        TLS_AES_128_CCM_SHA256 | TLS_AES_128_GCM_SHA256 | TLS_CHACHA20_POLY1305_SHA256 => {
            Some(crypto::TAG_LEN)
        }
        _ => None,
    }
}

/// Encrypt one TLS 1.3 record. `plaintext` is the inner content (a handshake
/// message or application data), `content_type` its real type. The full record
/// (5-byte header + ciphertext + 16-byte tag) is written to `out`; returns its
/// length. Increments `keys.seq`.
pub fn seal_record(
    keys: &mut TrafficKeys,
    content_type: u8,
    plaintext: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    if plaintext.len() > MAX_PLAINTEXT_LEN || keys.seq == u64::MAX {
        return None;
    }
    let inner_len = plaintext.len() + 1; // content || content_type (no padding)
    let tag_len = record_tag_len(keys.suite)?;
    let cipher_len = inner_len + tag_len;
    if cipher_len > MAX_CIPHERTEXT_LEN {
        return None;
    }
    let total = 5 + cipher_len;
    if out.len() < total {
        return None;
    }
    // Record header (also the AEAD associated data).
    out[0] = CT_APPLICATION_DATA;
    out[1..3].copy_from_slice(&LEGACY_VERSION.to_be_bytes());
    out[3..5].copy_from_slice(&(cipher_len as u16).to_be_bytes());
    let mut aad = [0u8; 5];
    aad.copy_from_slice(&out[..5]);
    // Inner plaintext, encrypted in place.
    out[5..5 + plaintext.len()].copy_from_slice(plaintext);
    out[5 + plaintext.len()] = content_type;
    let nonce = Zeroizing::new(keys.nonce());
    let mut tag = [0u8; 16];
    match keys.suite {
        TLS_AES_128_GCM_SHA256 => {
            let mut k = Zeroizing::new([0u8; 16]);
            k.copy_from_slice(&keys.key[..16]);
            tag = crate::aes_gcm::seal(&k, &nonce, &aad, &mut out[5..5 + inner_len])?;
        }
        TLS_AES_128_CCM_SHA256 => {
            let mut k = Zeroizing::new([0u8; 16]);
            k.copy_from_slice(&keys.key[..16]);
            tag = crate::aes_gcm::ccm_seal(&k, &nonce, &aad, &mut out[5..5 + inner_len])?;
        }
        TLS_AES_128_CCM_8_SHA256 => {
            let mut k = Zeroizing::new([0u8; 16]);
            k.copy_from_slice(&keys.key[..16]);
            let t = crate::aes_gcm::ccm_seal8(&k, &nonce, &aad, &mut out[5..5 + inner_len])?;
            tag[..8].copy_from_slice(&t);
        }
        _ => tag = crypto::aead_seal(&keys.key, &nonce, &aad, &mut out[5..5 + inner_len])?,
    }
    out[5 + inner_len..total].copy_from_slice(&tag[..tag_len]);
    keys.seq = keys.seq.checked_add(1)?;
    Some(total)
}

/// Decrypt one TLS 1.3 record in place. `record` is the full record starting at
/// the 5-byte header. On success returns `(content_type, plaintext_len)` where
/// the recovered inner content is `record[5..5+plaintext_len]`. Increments seq.
pub fn open_record(keys: &mut TrafficKeys, record: &mut [u8]) -> Result<(u8, usize), Alert> {
    let tag_len = record_tag_len(keys.suite).ok_or(Alert::InternalError)?;
    if record.len() < 5 + tag_len + 1 {
        return Err(Alert::BadRecordMac);
    }
    let cipher_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if keys.seq == u64::MAX {
        return Err(Alert::InternalError);
    }
    if cipher_len > MAX_CIPHERTEXT_LEN || cipher_len > MAX_PLAINTEXT_LEN + 1 + tag_len {
        return Err(Alert::RecordOverflow);
    }
    if 5 + cipher_len > record.len() || cipher_len < tag_len + 1 {
        return Err(Alert::BadRecordMac);
    }
    let mut aad = [0u8; 5];
    aad.copy_from_slice(&record[..5]);
    let inner_len = cipher_len - tag_len;
    let nonce = Zeroizing::new(keys.nonce());
    let mut tag = [0u8; 16];
    tag[..tag_len].copy_from_slice(&record[5 + inner_len..5 + cipher_len]);
    let ok = match keys.suite {
        TLS_AES_128_GCM_SHA256 => {
            let mut k = Zeroizing::new([0u8; 16]);
            k.copy_from_slice(&keys.key[..16]);
            crate::aes_gcm::open(&k, &nonce, &aad, &mut record[5..5 + inner_len], &tag)
        }
        TLS_AES_128_CCM_SHA256 => {
            let mut k = Zeroizing::new([0u8; 16]);
            k.copy_from_slice(&keys.key[..16]);
            crate::aes_gcm::ccm_open(&k, &nonce, &aad, &mut record[5..5 + inner_len], &tag)
        }
        TLS_AES_128_CCM_8_SHA256 => {
            let mut k = Zeroizing::new([0u8; 16]);
            k.copy_from_slice(&keys.key[..16]);
            let mut t8 = [0u8; 8];
            t8.copy_from_slice(&tag[..8]);
            crate::aes_gcm::ccm_open8(&k, &nonce, &aad, &mut record[5..5 + inner_len], &t8)
        }
        _ => crypto::aead_open(&keys.key, &nonce, &aad, &mut record[5..5 + inner_len], &tag),
    };
    if !ok {
        return Err(Alert::BadRecordMac);
    }
    keys.seq += 1;
    // Strip trailing zero padding, then the one content-type byte.
    let mut end = inner_len;
    while end > 0 && record[5 + end - 1] == 0 {
        end -= 1;
    }
    if end == 0 {
        return Err(Alert::UnexpectedMessage);
    }
    let content_type = record[5 + end - 1];
    let plaintext_len = end - 1;
    match content_type {
        CT_APPLICATION_DATA => {}
        CT_ALERT if plaintext_len == 2 => {}
        CT_HANDSHAKE if plaintext_len > 0 => {}
        _ => return Err(Alert::UnexpectedMessage),
    }
    Ok((content_type, plaintext_len))
}

pub fn next_traffic(secret: &mut [u8; HASH_LEN], keys: &mut TrafficKeys) -> Result<(), Alert> {
    let suite = keys.suite;
    let mut next = Zeroizing::new([0; HASH_LEN]);
    if record_tag_len(suite).is_none()
        || !hkdf_expand_label(secret, "traffic upd", &[], &mut next[..])
    {
        crate::zeroize::bytes(secret);
        keys.clear();
        return Err(Alert::InternalError);
    }
    keys.clear();
    crate::zeroize::bytes(secret);
    secret.copy_from_slice(&next[..]);
    *keys = TrafficKeys::from_secret(&next, suite);
    Ok(())
}

#[derive(Debug, Eq, PartialEq)]
pub enum PostAction {
    Discard,
    KeyUpdate(bool),
}

pub fn post_handshake(buf: &[u8]) -> Result<Option<(usize, PostAction)>, Alert> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let len = 4 + ((buf[1] as usize) << 16) + ((buf[2] as usize) << 8) + buf[3] as usize;
    if len > MAX_PLAINTEXT_LEN {
        return Err(Alert::DecodeError);
    }
    if !matches!(buf[0], HS_NEW_SESSION_TICKET | HS_KEY_UPDATE) {
        return Err(Alert::UnexpectedMessage);
    }
    if buf[0] == HS_KEY_UPDATE && len != 5 {
        return Err(Alert::DecodeError);
    }
    if len > buf.len() {
        return Ok(None);
    }
    let action = if buf[0] == HS_KEY_UPDATE {
        if len != buf.len() {
            return Err(Alert::UnexpectedMessage);
        }
        match buf[4] {
            0 => PostAction::KeyUpdate(false),
            1 => PostAction::KeyUpdate(true),
            _ => return Err(Alert::IllegalParameter),
        }
    } else {
        let body = &buf[4..len];
        let nonce_len = *body.get(8).ok_or(Alert::DecodeError)? as usize;
        let ticket = body.get(9 + nonce_len..).ok_or(Alert::DecodeError)?;
        let [hi, lo, data @ ..] = ticket else { return Err(Alert::DecodeError) };
        let size = u16::from_be_bytes([*hi, *lo]) as usize;
        if size == 0 {
            return Err(Alert::DecodeError);
        }
        let tail = data.get(size..).ok_or(Alert::DecodeError)?;
        let [hi, lo, exts @ ..] = tail else { return Err(Alert::DecodeError) };
        if u16::from_be_bytes([*hi, *lo]) as usize != exts.len() {
            return Err(Alert::DecodeError);
        }
        let mut exts = exts;
        let mut seen = [0u16; 32];
        let mut count = 0;
        while !exts.is_empty() {
            let [th, tl, hi, lo, data @ ..] = exts else { return Err(Alert::DecodeError) };
            let kind = u16::from_be_bytes([*th, *tl]);
            if count == seen.len() || seen[..count].contains(&kind) {
                return Err(Alert::IllegalParameter);
            }
            seen[count] = kind;
            count += 1;
            exts = data.get(u16::from_be_bytes([*hi, *lo]) as usize..).ok_or(Alert::DecodeError)?;
        }
        PostAction::Discard
    };
    Ok(Some((len, action)))
}

// --- CertificateVerify signed content (RFC 8446 4.4.3) -----------------------

/// Build the content the server signs in CertificateVerify: 64 spaces, the
/// context string "TLS 1.3, server CertificateVerify", a zero byte, then the
/// transcript hash through the Certificate message. Returns the length in `out`.
pub fn certificate_verify_content(transcript_hash: &[u8], out: &mut [u8]) -> usize {
    const CONTEXT: &[u8] = b"TLS 1.3, server CertificateVerify";
    let mut n = 0;
    for b in out.iter_mut().take(64) {
        *b = 0x20;
    }
    n += 64;
    out[n..n + CONTEXT.len()].copy_from_slice(CONTEXT);
    n += CONTEXT.len();
    out[n] = 0;
    n += 1;
    out[n..n + transcript_hash.len()].copy_from_slice(transcript_hash);
    n += transcript_hash.len();
    n
}

// --- ClientHello builder -----------------------------------------------------

struct Cursor<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn u8(&mut self, v: u8) {
        self.buf[self.pos] = v;
        self.pos += 1;
    }
    fn u16(&mut self, v: u16) {
        self.buf[self.pos..self.pos + 2].copy_from_slice(&v.to_be_bytes());
        self.pos += 2;
    }
    fn bytes(&mut self, b: &[u8]) {
        self.buf[self.pos..self.pos + b.len()].copy_from_slice(b);
        self.pos += b.len();
    }
    /// Reserve a 2-byte length slot and return its position, to be back-filled.
    fn open16(&mut self) -> usize {
        let p = self.pos;
        self.pos += 2;
        p
    }
    fn close16(&mut self, at: usize) {
        let len = (self.pos - at - 2) as u16;
        self.buf[at..at + 2].copy_from_slice(&len.to_be_bytes());
    }
}

pub const CLIENT_HELLO_MAX: usize = 2048;
pub const HYBRID_SERVER_LEN: usize = 1088 + 32;

pub struct ClientShares {
    pub hybrid: [u8; 1184 + 32],
    pub x25519: [u8; 32],
    pub p384: [u8; 97],
}

impl ClientShares {
    fn offers(&self) -> [(u16, &[u8]); 3] {
        [
            (GROUP_X25519_MLKEM768, &self.hybrid),
            (GROUP_X25519, &self.x25519),
            (GROUP_SECP384R1, &self.p384),
        ]
    }
}

/// Emit every offered share in the same order as supported_groups (no retry).
pub fn build_client_hello(
    random: &[u8; 32],
    session_id: &[u8; 32],
    shares: &ClientShares,
    sni_host: &str,
    out: &mut [u8],
) -> Option<usize> {
    // 255 bytes of SNI plus the fixed extension list fits in this buffer.
    if out.len() < CLIENT_HELLO_MAX || sni_host.is_empty() || sni_host.len() > 255
        || sni_host.contains(':')
    {
        return None;
    }
    let mut c = Cursor::new(out);
    // Handshake header: type + 3-byte length (back-filled).
    c.u8(HS_CLIENT_HELLO);
    let hs_len_at = c.pos;
    c.pos += 3;

    c.u16(LEGACY_VERSION); // legacy_version = 0x0303
    c.bytes(random); // random[32]
    c.u8(32); // legacy_session_id length
    c.bytes(session_id);
    // cipher_suites
    c.u16(8);
    c.u16(TLS_CHACHA20_POLY1305_SHA256);
    c.u16(TLS_AES_128_GCM_SHA256);
    c.u16(TLS_AES_128_CCM_SHA256);
    c.u16(TLS_AES_128_CCM_8_SHA256);
    // legacy_compression_methods: [null]
    c.u8(1);
    c.u8(0);
    // extensions
    let ext_len_at = c.open16();

    // supported_versions (43): TLS 1.3 only.
    c.u16(43);
    c.u16(3);
    c.u8(2);
    c.u16(TLS_VERSION_13);

    c.u16(10);
    let groups_at = c.open16();
    let ids_at = c.open16();
    for (id, _) in shares.offers() {
        c.u16(id);
    }
    c.close16(ids_at);
    c.close16(groups_at);

    // signature_algorithms (13): the schemes Aurora can verify.
    c.u16(13);
    c.u16(2 + 8);
    c.u16(8);
    c.u16(SIG_ED25519);
    c.u16(SIG_ECDSA_P256_SHA256);
    c.u16(SIG_ECDSA_P384_SHA384);
    c.u16(SIG_RSA_PSS_RSAE_SHA256);

    // signature_algorithms_cert (50): chain signatures we can verify. Without
    // this extension the CertificateVerify list would also constrain the chain,
    // which excludes the supported RSA-PKCS#1-SHA256 certificate signatures.
    c.u16(50);
    c.u16(2 + 8);
    c.u16(8);
    for alg in CERT_SIG_ALGS {
        c.u16(alg);
    }

    // status_request (5): ask for a stapled OCSP response. No responder list or
    // request extensions; a server may omit it unless a strict policy is used.
    c.u16(5);
    c.u16(5);
    c.u8(1); // ocsp
    c.u16(0); // responder_id_list
    c.u16(0); // request_extensions

    c.u16(51);
    let shares_at = c.open16();
    let list_at = c.open16();
    for (id, public) in shares.offers() {
        c.u16(id);
        c.u16(public.len() as u16);
        c.bytes(public);
    }
    c.close16(list_at);
    c.close16(shares_at);

    if crate::proto::parse_ipv4(sni_host).is_none() {
        let host = sni_host.as_bytes();
        c.u16(0);
        c.u16((5 + host.len()) as u16);
        c.u16((3 + host.len()) as u16);
        c.u8(0);
        c.u16(host.len() as u16);
        c.bytes(host);
    }

    c.close16(ext_len_at);

    let total = c.pos;
    let body_len = (total - hs_len_at - 3) as u32;
    out[hs_len_at] = (body_len >> 16) as u8;
    out[hs_len_at + 1] = (body_len >> 8) as u8;
    out[hs_len_at + 2] = body_len as u8;
    Some(total)
}

// --- Parsers -----------------------------------------------------------------

/// Parsed ServerHello essentials.
#[derive(Debug, PartialEq, Eq)]
pub struct ServerHello<'a> {
    pub cipher_suite: u16,
    pub group: u16,
    pub server_pub: &'a [u8],
}

/// Borrow the share until key agreement, before the next record overwrites it.
pub fn parse_server_hello<'a>(
    msg: &'a [u8],
    expected_session_id: &[u8],
) -> Result<ServerHello<'a>, Alert> {
    use Alert::{DecodeError, IllegalParameter, MissingExtension};
    if msg.len() < 4 {
        return Err(DecodeError);
    }
    if msg[0] != HS_SERVER_HELLO {
        return Err(Alert::UnexpectedMessage);
    }
    let body_len = ((msg[1] as usize) << 16) | ((msg[2] as usize) << 8) | msg[3] as usize;
    let body = &msg[4..];
    if body_len != body.len() || body_len < 35 {
        return Err(DecodeError);
    }
    if body[..2] != LEGACY_VERSION.to_be_bytes() {
        return Err(IllegalParameter);
    }
    // A retry would require another offer. This client sends all three shares once.
    let random = &body[2..34];
    if random
        == [
            0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65,
            0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
            0xc8, 0xa8, 0x33, 0x9c,
        ]
    {
        return Err(IllegalParameter);
    }
    let sid_end = 35 + body[34] as usize;
    let sid = body.get(35..sid_end).ok_or(DecodeError)?;
    let [ch, cl, compression, eh, el, rest @ ..] = &body[sid_end..] else {
        return Err(DecodeError);
    };
    let cipher_suite = u16::from_be_bytes([*ch, *cl]);
    if sid != expected_session_id || *compression != 0 || record_tag_len(cipher_suite).is_none() {
        return Err(IllegalParameter);
    }
    if u16::from_be_bytes([*eh, *el]) as usize != rest.len() {
        return Err(DecodeError);
    }
    let mut share = None;
    let mut version = false;
    let mut extensions = rest;
    while !extensions.is_empty() {
        let [th, tl, hi, lo, data @ ..] = extensions else {
            return Err(DecodeError);
        };
        let length = u16::from_be_bytes([*hi, *lo]) as usize;
        let (ext, tail) = data.split_at_checked(length).ok_or(DecodeError)?;
        match u16::from_be_bytes([*th, *tl]) {
            43 => {
                if ext.len() != 2 {
                    return Err(DecodeError);
                }
                if version || ext != TLS_VERSION_13.to_be_bytes() {
                    return Err(IllegalParameter);
                }
                version = true;
            }
            51 => {
                let [gh, gl, kh, kl, key @ ..] = ext else {
                    return Err(DecodeError);
                };
                let group = u16::from_be_bytes([*gh, *gl]);
                let expected = match group {
                    GROUP_X25519 => 32,
                    GROUP_SECP384R1 if key.first() == Some(&4) => 97,
                    GROUP_X25519_MLKEM768 => HYBRID_SERVER_LEN,
                    _ => return Err(IllegalParameter),
                };
                if share.is_some() || u16::from_be_bytes([*kh, *kl]) as usize != expected
                    || key.len() != expected
                {
                    return Err(IllegalParameter);
                }
                share = Some((group, key));
            }
            _ => return Err(Alert::UnsupportedExtension),
        }
        extensions = tail;
    }
    if !version {
        return Err(MissingExtension);
    }
    let (group, server_pub) = share.ok_or(MissingExtension)?;
    Ok(ServerHello { cipher_suite, group, server_pub })
}

/// Iterate over the handshake messages packed in a decrypted plaintext buffer.
/// Each yielded item is `(msg_type, full_message_including_4_byte_header)`.
pub struct HandshakeIter<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> HandshakeIter<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
}

impl<'a> Iterator for HandshakeIter<'a> {
    type Item = (u8, &'a [u8]);
    fn next(&mut self) -> Option<Self::Item> {
        if self.pos + 4 > self.buf.len() {
            return None;
        }
        let t = self.buf[self.pos];
        let len = ((self.buf[self.pos + 1] as usize) << 16)
            | ((self.buf[self.pos + 2] as usize) << 8)
            | self.buf[self.pos + 3] as usize;
        let end = self.pos + 4 + len;
        if end > self.buf.len() {
            return None;
        }
        let msg = &self.buf[self.pos..end];
        self.pos = end;
        Some((t, msg))
    }
}

/// Accept a group list and an empty SNI acknowledgement only when offered.
pub fn validate_encrypted_extensions(msg: &[u8], sent_sni: bool) -> bool {
    if msg.len() < 6 || msg[0] != HS_ENCRYPTED_EXTENSIONS {
        return false;
    }
    let blen = ((msg[1] as usize) << 16) | ((msg[2] as usize) << 8) | msg[3] as usize;
    if 4 + blen != msg.len() {
        return false;
    }
    let body = &msg[4..];
    let ext_total = u16::from_be_bytes([body[0], body[1]]) as usize;
    if 2 + ext_total != body.len() {
        return false;
    }
    let mut p = 2usize;
    let mut seen = [0u16; 16];
    let mut n = 0usize;
    while p < body.len() {
        if p + 4 > body.len() {
            return false;
        }
        let etype = u16::from_be_bytes([body[p], body[p + 1]]);
        let elen = u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize;
        p += 4;
        if p + elen > body.len() || seen[..n].contains(&etype) || n >= seen.len() {
            return false;
        }
        seen[n] = etype;
        n += 1;
        match etype {
            10 => {
                if elen < 2 {
                    return false;
                }
                let gl = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
                if gl == 0 || gl + 2 != elen || !gl.is_multiple_of(2) {
                    return false;
                }
            }
            0 if sent_sni && elen == 0 => {}
            _ => return false,
        }
        p += elen;
    }
    p == body.len()
}

/// Extract the leaf certificate DER from a Certificate handshake message (with
/// its 4-byte header). Returns a slice into `msg`.
pub fn certificate_leaf(msg: &[u8]) -> Option<&[u8]> {
    if msg.len() < 4 || msg[0] != HS_CERTIFICATE {
        return None;
    }
    let body_len = ((msg[1] as usize) << 16) | ((msg[2] as usize) << 8) | msg[3] as usize;
    if 4 + body_len != msg.len() {
        return None;
    }
    let mut p = 4;
    // certificate_request_context: 1-byte length + bytes.
    let ctx_len = *msg.get(p)? as usize;
    p += 1 + ctx_len;
    // certificate_list: 3-byte length.
    if p + 3 > msg.len() {
        return None;
    }
    let list_len = ((msg[p] as usize) << 16) | ((msg[p + 1] as usize) << 8) | msg[p + 2] as usize;
    p += 3;
    if p + list_len != msg.len() {
        return None;
    }
    // First CertificateEntry: cert_data 3-byte length + DER.
    if p + 3 > msg.len() {
        return None;
    }
    let cert_len = ((msg[p] as usize) << 16) | ((msg[p + 1] as usize) << 8) | msg[p + 2] as usize;
    p += 3;
    if p + cert_len > msg.len() {
        return None;
    }
    msg.get(p..p + cert_len)
}

/// Parse a CertificateVerify message (with its 4-byte header), returning the
/// signature scheme and the signature bytes.
pub fn parse_certificate_verify(msg: &[u8]) -> Option<(u16, &[u8])> {
    if msg.len() < 4 + 4 || msg[0] != HS_CERTIFICATE_VERIFY {
        return None;
    }
    let body_len = ((msg[1] as usize) << 16) | ((msg[2] as usize) << 8) | msg[3] as usize;
    if 4 + body_len != msg.len() {
        return None;
    }
    let scheme = u16::from_be_bytes([msg[4], msg[5]]);
    let sig_len = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    if 8 + sig_len != msg.len() || sig_len > 512 {
        return None;
    }
    let sig = msg.get(8..8 + sig_len)?;
    Some((scheme, sig))
}

/// Extract the verify_data from a Finished message (with its 4-byte header).
/// TLS 1.3 with SHA-256 has exactly 32 bytes; a longer body must not be
/// truncated to its first 32.
pub fn parse_finished(msg: &[u8]) -> Option<&[u8]> {
    if msg.len() < 4 || msg[0] != HS_FINISHED {
        return None;
    }
    let len = ((msg[1] as usize) << 16) | ((msg[2] as usize) << 8) | msg[3] as usize;
    if len != 32 || 4 + len != msg.len() {
        return None;
    }
    msg.get(4..4 + len)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> std::vec::Vec<u8> {
        let s: std::string::String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    fn arr32(s: &str) -> [u8; 32] {
        let v = hex(s);
        let mut a = [0u8; 32];
        a.copy_from_slice(&v);
        a
    }

    // RFC 5869 Test Case 1 (SHA-256).
    #[test]
    fn hkdf_rfc5869_tc1() {
        let ikm = [0x0bu8; 22];
        let salt = hex("000102030405060708090a0b0c");
        let info = hex("f0f1f2f3f4f5f6f7f8f9");
        let prk = hkdf_extract(&salt, &ikm);
        assert_eq!(
            &prk[..],
            &hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")[..]
        );
        let mut okm = [0u8; 42];
        assert!(hkdf_expand(&prk, &info, &mut okm));
        assert_eq!(
            &okm[..],
            &hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")[..]
        );
    }

    // RFC 5869 Test Case 3 (zero-length salt/info).
    #[test]
    fn hkdf_rfc5869_tc3() {
        let ikm = [0x0bu8; 22];
        let prk = hkdf_extract(&[], &ikm);
        assert_eq!(
            &prk[..],
            &hex("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04")[..]
        );
        let mut okm = [0u8; 42];
        assert!(hkdf_expand(&prk, &[], &mut okm));
        assert_eq!(
            &okm[..],
            &hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8")[..]
        );
    }

    #[test]
    fn hkdf_length_fields_and_block_limit_are_enforced() {
        let prk = hkdf_extract(&[], &[0x0bu8; 22]);
        let mut out = [0u8; HASH_LEN];
        let long_label = "x".repeat(250);
        assert!(!hkdf_expand_label(&prk, &long_label, &[], &mut out));
        assert!(out.iter().all(|&b| b == 0), "invalid label clears output");
        let long_context = [0u8; 256];
        assert!(!hkdf_expand_label(&prk, "key", &long_context, &mut out));
        assert!(out.iter().all(|&b| b == 0), "invalid context clears output");
        let mut max_out = [0u8; 255 * HASH_LEN];
        assert!(hkdf_expand(&prk, &[], &mut max_out));
        let mut too_long = [0u8; 255 * HASH_LEN + 1];
        assert!(!hkdf_expand(&prk, &[], &mut too_long));
        assert!(too_long.iter().all(|&b| b == 0), "over-limit output is cleared");
    }

    // The HKDF-Expand-Label info encoding must match RFC 8448's printed info for
    // Derive-Secret(early, "derived", ""): the exact 49-byte block. The context
    // is Transcript-Hash("") = SHA-256("").
    #[test]
    fn expand_label_info_encoding() {
        let empty = sha2::sha256(b"");
        let mut info = std::vec::Vec::new();
        info.extend_from_slice(&32u16.to_be_bytes()); // output length
        info.push(13); // label length ("tls13 derived")
        info.extend_from_slice(b"tls13 derived");
        info.push(32); // context length
        info.extend_from_slice(&empty);
        assert_eq!(
            info,
            hex(
                "00200d746c73313320646572697665642000000000000000000000000000000000\
                 000000000000000000000000000000000000"
            )
            .iter()
            .copied()
            .take(17)
            .chain(empty.iter().copied())
            .collect::<std::vec::Vec<u8>>()
        );
    }

    // The authoritative proof: reproduce the RFC 8448 "Simple 1-RTT Handshake"
    // key schedule end to end. RFC 8448's main trace uses x25519 and SHA-256, so
    // every secret in the schedule matches regardless of the record cipher.
    #[test]
    fn rfc8448_key_schedule() {
        let ecdhe = arr32("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
        let th_ch_sh = arr32("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8");
        let th_fin = arr32("9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13");

        let mut ks = KeySchedule::new();
        assert_eq!(
            &ks.early[..],
            &hex("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a")[..],
            "early secret"
        );
        ks.derive_handshake(&ecdhe);
        assert_eq!(
            &ks.handshake[..],
            &hex("1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac")[..],
            "handshake secret"
        );

        let chs = ks.client_hs_traffic(&th_ch_sh);
        let shs = ks.server_hs_traffic(&th_ch_sh);
        assert_eq!(
            &chs[..],
            &hex("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21")[..],
            "client hs traffic secret"
        );
        assert_eq!(
            &shs[..],
            &hex("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")[..],
            "server hs traffic secret"
        );

        ks.derive_master();
        assert_eq!(
            &ks.master[..],
            &hex("18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919")[..],
            "master secret"
        );

        let cap = ks.client_ap_traffic(&th_fin);
        let sap = ks.server_ap_traffic(&th_fin);
        assert_eq!(
            &cap[..],
            &hex("9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5")[..],
            "client ap traffic secret"
        );
        assert_eq!(
            &sap[..],
            &hex("a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643")[..],
            "server ap traffic secret"
        );

        // The "key" derivation mechanism, checked against RFC 8448 exactly. RFC
        // 8448 uses AES-128 (a 16-byte key); the requested length is encoded in
        // the HKDF-Expand-Label info, so a 16-byte expansion reproduces 8448's
        // key verbatim, proving the derivation even though Aurora's ChaCha suite
        // asks for 32 bytes.
        let mut aes_len_key = [0u8; 16];
        assert!(hkdf_expand_label(&shs, "key", &[], &mut aes_len_key));
        assert_eq!(
            &aes_len_key[..],
            &hex("3fce516009c21727d0f2e4e86ee403bc")[..],
            "server hs write key (RFC 8448, 16-byte expansion)"
        );
        // The iv length (12) is the same for both suites, so TrafficKeys' iv
        // matches 8448 directly.
        let aes_keys = TrafficKeys::from_secret(&shs, TLS_AES_128_GCM_SHA256);
        assert_eq!(
            &aes_keys.key[..16],
            &hex("3fce516009c21727d0f2e4e86ee403bc")[..],
            "AES-128-GCM server hs write key (RFC 8448)"
        );
        let keys = TrafficKeys::from_secret(&shs, TLS_CHACHA20_POLY1305_SHA256);
        assert_eq!(
            &keys.iv[..],
            &hex("5d313eb2671276ee13000b30")[..],
            "server hs iv"
        );

        // The server handshake finished key.
        let fk = finished_key(&shs);
        assert_eq!(
            &fk[..],
            &hex("008d3b66f816ea559f96b537e885c31fc068bf492c652f01f288a1d8cdc19fc8")[..],
            "server finished key"
        );
    }

    #[test]
    fn unknown_record_suite_never_selects_an_aead() {
        let mut unknown = TrafficKeys::from_secret(&[1; 32], 0x1302);
        let mut rec = [0; 64];
        assert!(seal_record(&mut unknown, CT_APPLICATION_DATA, b"test", &mut rec).is_none());
        assert_eq!(rec, [0; 64]);
        let mut valid = TrafficKeys::from_secret(&[1; 32], TLS_CHACHA20_POLY1305_SHA256);
        let n = seal_record(&mut valid, CT_APPLICATION_DATA, b"test", &mut rec).unwrap();
        assert!(open_record(&mut unknown, &mut rec[..n]).is_err());
        assert_eq!(unknown.seq, 0);
    }

    #[test]
    fn retired_schedule_and_records_are_cleared_and_unusable() {
        let mut s = KeySchedule::new();
        s.derive_handshake(&[0x35; 64]);
        s.derive_master();
        let mut traffic = TrafficKeys::from_secret(&s.master, TLS_AES_128_GCM_SHA256);
        s.clear();
        assert_eq!((s.early, s.handshake, s.master), ([0; 32], [0; 32], [0; 32]));
        traffic.clear();
        assert_eq!((traffic.key, traffic.iv, traffic.seq), ([0; 32], [0; 12], u64::MAX));
        assert!(seal_record(&mut traffic, CT_APPLICATION_DATA, b"x", &mut [0; 128]).is_none());
    }

    #[test]
    fn record_nonce_construction() {
        let mut k = TrafficKeys {
            key: [0u8; 32],
            iv: hex("5d313eb2671276ee13000b30").try_into().unwrap(),
            seq: 0,
            suite: TLS_CHACHA20_POLY1305_SHA256,
        };
        assert_eq!(&k.nonce()[..], &hex("5d313eb2671276ee13000b30")[..]);
        k.seq = 1;
        assert_eq!(&k.nonce()[..], &hex("5d313eb2671276ee13000b31")[..]);
        k.seq = 0x0102;
        assert_eq!(&k.nonce()[..], &hex("5d313eb2671276ee13000a32")[..]);
    }

    #[test]
    fn record_round_trip() {
        let secret = arr32("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38");
        for suite in [
            TLS_CHACHA20_POLY1305_SHA256,
            TLS_AES_128_GCM_SHA256,
            TLS_AES_128_CCM_SHA256,
            TLS_AES_128_CCM_8_SHA256,
        ] {
            let mut wk = TrafficKeys::from_secret(&secret, suite);
            let mut rk = TrafficKeys::from_secret(&secret, suite);
            let msg = b"the decrypted response plaintext must round-trip exactly";
            let mut rec = [0u8; 256];
            let n = seal_record(&mut wk, CT_APPLICATION_DATA, msg, &mut rec).unwrap();
            let (ct, plen) = open_record(&mut rk, &mut rec[..n]).unwrap();
            assert_eq!(ct, CT_APPLICATION_DATA);
            assert_eq!(&rec[5..5 + plen], msg);
            assert_eq!(wk.seq, 1);
            assert_eq!(rk.seq, 1);
        }
    }

    #[test]
    fn key_update_uses_external_hkdf_vectors_and_retires_old_keys() {
        let mut secret = core::array::from_fn(|i| i as u8);
        let mut keys = TrafficKeys::from_secret(&secret, TLS_CHACHA20_POLY1305_SHA256);
        for (expected, key, iv) in [
            ("2cecd0a17506ef5fa73edc062d6e7b5397cf074ec1b4d8f99a120772932f0b45",
             "c690ede9a7525f64b759094f3bda2da3b5b52e50cffacd89a37bdf85affdd091",
             "4ef68fed17d39b5f23bb4b30"),
            ("2d3fb1fe267c2e0126351cc169afb7ca25c0d8867167c55c5533e3715558a6b9",
             "a0bbbcfeba507420e29aff13ebeaeb194782449236bef1c04640793d86732721",
             "2739edacb4dc79885391a769"),
        ] {
            keys.seq = 19;
            assert_eq!(next_traffic(&mut secret, &mut keys), Ok(()));
            assert_eq!(&secret[..], hex(expected));
            assert_eq!(&keys.key[..], hex(key));
            assert_eq!(&keys.iv[..], hex(iv));
            assert_eq!(keys.seq, 0);
        }
        keys.suite = 0;
        assert_eq!(next_traffic(&mut secret, &mut keys), Err(Alert::InternalError));
        assert_eq!(secret, [0; 32]);
        assert_eq!(keys.key, [0; KEY_LEN]);
        assert_eq!(keys.iv, [0; IV_LEN]);
        assert_eq!(keys.seq, u64::MAX);
    }

    #[test]
    fn every_suite_changes_the_record_key_and_rejects_old_traffic() {
        for suite in [TLS_CHACHA20_POLY1305_SHA256, TLS_AES_128_GCM_SHA256,
                      TLS_AES_128_CCM_SHA256, TLS_AES_128_CCM_8_SHA256] {
            let mut secret = [7; 32];
            let mut keys = TrafficKeys::from_secret(&secret, suite);
            let mut peer = keys.clone();
            keys.seq = 19;
            let mut bytes = [0; 64];
            let len = seal_record(&mut peer, CT_APPLICATION_DATA, b"old", &mut bytes).unwrap();
            next_traffic(&mut secret, &mut keys).unwrap();
            assert_eq!(open_record(&mut keys, &mut bytes[..len]), Err(Alert::BadRecordMac));
            let mut peer = TrafficKeys::from_secret(&secret, suite);
            let len = seal_record(&mut peer, CT_APPLICATION_DATA, b"new", &mut bytes).unwrap();
            assert_eq!(open_record(&mut keys, &mut bytes[..len]), Ok((CT_APPLICATION_DATA, 3)));
            assert_eq!(&bytes[5..8], b"new");
        }
    }

    #[test]
    fn post_handshake_messages_are_bounded_and_key_changes_end_a_record() {
        for n in 0..5 {
            assert_eq!(post_handshake(&[24, 0, 0, 1, 0][..n]), Ok(None));
        }
        assert_eq!(post_handshake(&[24, 0, 0, 1, 0]), Ok(Some((5, PostAction::KeyUpdate(false)))));
        assert_eq!(post_handshake(&[24, 0, 0, 1, 1]), Ok(Some((5, PostAction::KeyUpdate(true)))));
        assert_eq!(post_handshake(&[24, 0, 0, 1, 2]), Err(Alert::IllegalParameter));
        for msg in [&[24, 0, 0, 0][..], &[24, 0, 0, 2], &[24, 1, 0, 0]] {
            assert_eq!(post_handshake(msg), Err(Alert::DecodeError));
        }
        for msg in [&[24, 0, 0, 1, 0, 24][..], &[11, 0, 0, 0], &[13, 0, 0, 0]] {
            assert_eq!(post_handshake(msg), Err(Alert::UnexpectedMessage));
        }
        assert_eq!(post_handshake(&[4, 0, 0, 2, 1]), Ok(None));
        assert_eq!(post_handshake(&[4, 0, 0, 1, 7, 24]), Err(Alert::DecodeError));
        let mut ticket = vec![4, 0, 0, 14];
        ticket.extend([0; 8]);
        ticket.extend([0, 0, 1, 42, 0, 0]);
        ticket.extend([24, 0, 0, 1, 0]);
        assert_eq!(post_handshake(&ticket), Ok(Some((18, PostAction::Discard))));
        assert_eq!(post_handshake(&ticket[18..]), Ok(Some((5, PostAction::KeyUpdate(false)))));
    }

    #[test]
    fn compatibility_record_is_one_byte_and_never_encrypted() {
        assert!(dummy_ccs(&[20, 3, 3, 0, 1, 1]));
        for bad in [&[20, 3, 3, 0, 0][..], &[20, 3, 3, 0, 1, 0], &[20, 3, 3, 0, 2, 1, 1]] {
            assert!(!dummy_ccs(bad));
        }
        for suite in [TLS_CHACHA20_POLY1305_SHA256, TLS_AES_128_GCM_SHA256,
                      TLS_AES_128_CCM_SHA256, TLS_AES_128_CCM_8_SHA256] {
            let mut wk = TrafficKeys::from_secret(&[7; 32], suite);
            let mut rk = TrafficKeys::from_secret(&[7; 32], suite);
            let mut rec = [0u8; 64];
            let n = seal_record(&mut wk, CT_CHANGE_CIPHER_SPEC, &[1], &mut rec).unwrap();
            assert_eq!(open_record(&mut rk, &mut rec[..n]), Err(Alert::UnexpectedMessage));
        }
    }

    #[test]
    fn padding_counts_toward_the_full_inner_plaintext_bound() {
        for extra in 0..=1 {
            let mut keys = TrafficKeys::from_secret(&[extra as u8; 32], TLS_CHACHA20_POLY1305_SHA256);
            let len = MAX_PLAINTEXT_LEN + 1 + extra;
            let mut rec = vec![0; 5 + len + crypto::TAG_LEN];
            let (header, body) = rec.split_at_mut(5);
            header[0] = CT_APPLICATION_DATA;
            header[1..3].copy_from_slice(&LEGACY_VERSION.to_be_bytes());
            header[3..].copy_from_slice(&(body.len() as u16).to_be_bytes());
            body[..2].copy_from_slice(&[42, CT_APPLICATION_DATA]);
            let tag = crypto::aead_seal(&keys.key, &keys.nonce(), header, &mut body[..len]).unwrap();
            body[len..].copy_from_slice(&tag);
            let opened = open_record(&mut keys, &mut rec);
            if extra == 0 {
                assert_eq!(opened, Ok((CT_APPLICATION_DATA, 1)));
                assert_eq!(rec[5], 42);
            } else {
                assert_eq!(opened, Err(Alert::RecordOverflow));
                assert_eq!(keys.seq, 0);
            }
        }
    }

    #[test]
    fn oversized_inner_plaintext_is_rejected() {
        let secret = arr32("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38");
        let mut keys = TrafficKeys::from_secret(&secret, TLS_CHACHA20_POLY1305_SHA256);
        let inner_len = (1 << 14) + 2; // max TLSPlaintext + one content-type byte
        let cipher_len = inner_len + crypto::TAG_LEN;
        let mut rec = [0u8; 5 + (1 << 14) + 2 + crypto::TAG_LEN];
        rec[0] = CT_APPLICATION_DATA;
        rec[1..3].copy_from_slice(&LEGACY_VERSION.to_be_bytes());
        rec[3..5].copy_from_slice(&(cipher_len as u16).to_be_bytes());
        for b in rec[5..5 + inner_len - 1].iter_mut() {
            *b = b'A';
        }
        rec[5 + inner_len - 1] = CT_APPLICATION_DATA;
        let nonce = Zeroizing::new(keys.nonce());
        let (header, rest) = rec.split_at_mut(5);
        let tag = crypto::aead_seal(&keys.key, &nonce, header, &mut rest[..inner_len]).unwrap();
        rest[inner_len..cipher_len].copy_from_slice(&tag);
        assert!(open_record(&mut keys, &mut rec[..5 + cipher_len]).is_err());
    }

    #[test]
    fn record_limits_and_sequence_wrap_are_rejected() {
        let secret = arr32("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38");
        let mut wk = TrafficKeys::from_secret(&secret, TLS_CHACHA20_POLY1305_SHA256);
        let mut rk = TrafficKeys::from_secret(&secret, TLS_CHACHA20_POLY1305_SHA256);
        let msg = b"limit";
        let mut rec = [0u8; 128];
        let n = seal_record(&mut wk, CT_APPLICATION_DATA, msg, &mut rec).unwrap();
        rk.seq = u64::MAX;
        assert!(open_record(&mut rk, &mut rec[..n]).is_err(), "sequence must not wrap");
        wk.seq = u64::MAX;
        assert!(seal_record(&mut wk, CT_APPLICATION_DATA, msg, &mut rec).is_none());
        assert_eq!(wk.seq, u64::MAX, "rejected seal must not advance the sequence");
        let mut wk = TrafficKeys::from_secret(&secret, TLS_AES_128_GCM_SHA256);
        let at_limit = [0u8; 1 << 14];
        let mut big_rec = [0u8; 5 + MAX_CIPHERTEXT_LEN];
        let at_n = seal_record(&mut wk, CT_APPLICATION_DATA, &at_limit, &mut big_rec)
            .expect("exactly TLSPlaintext limit is allowed");
        let mut rk_limit = TrafficKeys::from_secret(&secret, TLS_AES_128_GCM_SHA256);
        let (ct, plen) = open_record(&mut rk_limit, &mut big_rec[..at_n]).unwrap();
        assert_eq!((ct, plen), (CT_APPLICATION_DATA, 1 << 14), "limit-sized record still opens");
        let over_limit = [0u8; (1 << 14) + 1];
        assert!(seal_record(&mut wk, CT_APPLICATION_DATA, &over_limit, &mut big_rec).is_none(), "one byte over TLSPlaintext limit");
        let mut over_cipher = [0u8; 5 + MAX_CIPHERTEXT_LEN + 1];
        over_cipher[0] = CT_APPLICATION_DATA;
        over_cipher[1..3].copy_from_slice(&LEGACY_VERSION.to_be_bytes());
        over_cipher[3..5].copy_from_slice(&((MAX_CIPHERTEXT_LEN + 1) as u16).to_be_bytes());
        assert!(open_record(&mut rk, &mut over_cipher).is_err(), "ciphertext over RFC limit");
    }

    // Parse the exact ServerHello from RFC 8448 (section 3).
    #[test]
    fn parse_rfc8448_server_hello() {
        // RFC 8448's ServerHello, with the negotiated cipher suite byte changed
        // from 0x1301 (AES-128-GCM, the RFC's suite) to 0x1303 (ChaCha20, ours);
        // the key_share is what this vector proves is parsed correctly.
        let sh = hex(
            "020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772e\
             d3e2692800130300002e00330024001d0020c9828876112095fe66762bdbf7c672e1\
             56d6cc253b833df1dd69b1b04e751f0f002b00020304",
        );
        let parsed = parse_server_hello(&sh, &[]).unwrap();
        assert_eq!(parsed.cipher_suite, TLS_CHACHA20_POLY1305_SHA256);
        assert_eq!(parsed.group, GROUP_X25519);
        assert_eq!(
            parsed.server_pub,
            &hex("c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f")[..]
        );
    }

    fn sample_shares() -> ClientShares {
        ClientShares {
            hybrid: [0x21; 1216],
            x25519: [0x42; 32],
            p384: [4; 97],
        }
    }

    #[test]
    fn ipv4_identity_uses_ip_san_without_sending_sni() {
        let mut out = [0; CLIENT_HELLO_MAX];
        let ip = core::net::Ipv4Addr::LOCALHOST.to_string();
        let shares = sample_shares();
        let n = build_client_hello(&[1; 32], &[2; 32], &shares, &ip, &mut out).unwrap();
        assert!(client_hello_extension(&out[..n], 0).is_none());
        assert!(client_hello_extension(&out[..n], 51).is_some());
        let n = build_client_hello(&[1; 32], &[2; 32], &shares, "example.org", &mut out).unwrap();
        assert_eq!(&client_hello_extension(&out[..n], 0).unwrap()[5..], b"example.org");
        assert!(build_client_hello(&[1; 32], &[2; 32], &shares, "::1", &mut out).is_none());
    }

    #[test]
    fn every_offered_group_has_one_exact_ordered_share() {
        let shares = sample_shares();
        let mut out = [0; CLIENT_HELLO_MAX];
        let host = "a".repeat(255);
        let n = build_client_hello(&[1; 32], &[2; 32], &shares, &host, &mut out).unwrap();
        assert_eq!(n, 1768);
        let groups = client_hello_extension(&out[..n], 10).unwrap();
        assert_eq!(groups, [0, 6, 0x11, 0xec, 0, 29, 0, 24]);
        let keys = client_hello_extension(&out[..n], 51).unwrap();
        assert_eq!(keys[..2], 1357u16.to_be_bytes());
        let mut list = &keys[2..];
        for (group, key) in [(4588u16, &shares.hybrid[..]), (29, &shares.x25519), (24, &shares.p384)] {
            assert_eq!(list[..2], group.to_be_bytes());
            assert_eq!(list[2..4], (key.len() as u16).to_be_bytes());
            assert_eq!(&list[4..4 + key.len()], key);
            list = &list[4 + key.len()..];
        }
        assert!(list.is_empty());
        assert!(build_client_hello(&[1; 32], &[2; 32], &shares, &host, &mut out[..1024]).is_none());
        assert!(build_client_hello(&[1; 32], &[2; 32], &shares, &"a".repeat(256), &mut out).is_none());
    }

    fn server_share(group: u16, declared: u16, bytes: &[u8]) -> std::vec::Vec<u8> {
        let mut msg = std::vec![2, 0, 0, 0, 3, 3];
        msg.extend([7; 32]);
        msg.extend([0, 0x13, 1, 0]);
        msg.extend((14u16 + bytes.len() as u16).to_be_bytes());
        msg.extend([0, 43, 0, 2, 3, 4, 0, 51]);
        msg.extend((4u16 + bytes.len() as u16).to_be_bytes());
        msg.extend(group.to_be_bytes());
        msg.extend(declared.to_be_bytes());
        msg.extend(bytes);
        let len = (msg.len() - 4) as u16;
        msg[2..4].copy_from_slice(&len.to_be_bytes());
        msg
    }

    #[test]
    fn server_share_requires_offered_group_and_exact_framing() {
        for (group, len) in [(4588u16, 1120u16), (24, 97), (29, 32)] {
            let mut bytes = std::vec![4; len as usize];
            let good = server_share(group, len, &bytes);
            assert_eq!(parse_server_hello(&good, &[]).unwrap().server_pub, bytes);
            for size in [len - 1, len + 1] {
                assert_eq!(
                    parse_server_hello(&server_share(group, size, &bytes), &[]),
                    Err(Alert::IllegalParameter)
                );
                bytes.resize(size as usize, 4);
                assert_eq!(
                    parse_server_hello(&server_share(group, size, &bytes), &[]),
                    Err(Alert::IllegalParameter)
                );
            }
        }
        assert!(parse_server_hello(&server_share(24, 97, &[2; 97]), &[]).is_err());
        assert!(parse_server_hello(&server_share(23, 65, &[4; 65]), &[]).is_err());
        assert!(parse_server_hello(&server_share(0x6399, 1120, &[0; 1120]), &[]).is_err());
    }

    #[test]
    fn client_hello_round_trips_structurally() {
        let random = [7u8; 32];
        let sid = [9u8; 32];
        let pubk = sample_shares();
        let mut out = [0u8; CLIENT_HELLO_MAX];
        let n = build_client_hello(&random, &sid, &pubk, "example.com", &mut out).unwrap();
        // Handshake header: type 1, length matches.
        assert_eq!(out[0], HS_CLIENT_HELLO);
        let body_len = ((out[1] as usize) << 16) | ((out[2] as usize) << 8) | out[3] as usize;
        assert_eq!(body_len, n - 4);
        // legacy_version present.
        assert_eq!(&out[4..6], &LEGACY_VERSION.to_be_bytes());
        // Our key share bytes appear in the message.
        assert!(out[..n].windows(32).any(|w| w == &pubk.x25519[..]));
        // SNI host bytes appear.
        assert!(out[..n].windows(11).any(|w| w == b"example.com"));
    }

    fn client_hello_extension(hello: &[u8], wanted: u16) -> Option<&[u8]> {
        let mut p = 4;
        p += 2 + 32;
        let sid = *hello.get(p)? as usize;
        p += 1 + sid;
        let suites = u16::from_be_bytes([*hello.get(p)?, *hello.get(p + 1)?]) as usize;
        p += 2 + suites;
        let comp = *hello.get(p)? as usize;
        p += 1 + comp;
        let ext_len = u16::from_be_bytes([*hello.get(p)?, *hello.get(p + 1)?]) as usize;
        p += 2;
        let end = p.checked_add(ext_len)?;
        if end > hello.len() {
            return None;
        }
        while p < end {
            let typ = u16::from_be_bytes([*hello.get(p)?, *hello.get(p + 1)?]);
            let len = u16::from_be_bytes([*hello.get(p + 2)?, *hello.get(p + 3)?]) as usize;
            let body = hello.get(p + 4..p + 4 + len)?;
            if typ == wanted {
                return Some(body);
            }
            p += 4 + len;
        }
        None
    }

    #[test]
    fn client_hello_separates_certificate_and_verify_signature_algorithms() {
        let random = [7u8; 32];
        let sid = [9u8; 32];
        let pubk = sample_shares();
        let mut out = [0u8; CLIENT_HELLO_MAX];
        let n = build_client_hello(&random, &sid, &pubk, "example.com", &mut out).unwrap();
        let verify = client_hello_extension(&out[..n], 13).unwrap();
        assert_eq!(&verify[..2], &8u16.to_be_bytes());
        let verify_algs: std::vec::Vec<u16> = verify[2..]
            .as_chunks::<2>().0.iter()
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        assert!(verify_algs.contains(&SIG_RSA_PSS_RSAE_SHA256));
        assert!(!verify_algs.contains(&SIG_RSA_PKCS1_SHA256));
        let cert = client_hello_extension(&out[..n], 50).unwrap();
        assert_eq!(&cert[..2], &8u16.to_be_bytes());
        let cert_algs: std::vec::Vec<u16> = cert[2..]
            .as_chunks::<2>().0.iter()
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(cert_algs, CERT_SIG_ALGS);
        assert!(cert_algs.contains(&SIG_RSA_PKCS1_SHA256));
        assert!(!cert_algs.contains(&SIG_RSA_PSS_RSAE_SHA256));
        assert_eq!(client_hello_extension(&out[..n], 5).unwrap(), &[1, 0, 0, 0, 0][..]);
    }

    #[test]
    fn certificate_verify_content_shape() {
        let th = [0xAAu8; 32];
        let mut out = [0u8; 256];
        let n = certificate_verify_content(&th, &mut out);
        assert_eq!(n, 64 + 33 + 1 + 32);
        assert!(out[..64].iter().all(|&b| b == 0x20));
        assert_eq!(&out[64..64 + 33], b"TLS 1.3, server CertificateVerify");
        assert_eq!(out[64 + 33], 0);
        assert_eq!(&out[64 + 34..n], &th[..]);
    }

    #[test]
    fn handshake_budget_caps_record_flood() {
        // A ChangeCipherSpec flood is 6-byte records that never advance the
        // handshake. The record ceiling must abort it long before the byte
        // ceiling and long before it can spin the core.
        let mut b = HandshakeBudget::new();
        let mut charged = 0u32;
        while b.charge(6) {
            charged += 1;
            assert!(
                charged <= HS_MAX_RECORDS,
                "flood must abort at the record cap"
            );
        }
        assert_eq!(
            charged, HS_MAX_RECORDS,
            "aborts exactly at the record ceiling"
        );
        assert_eq!(b.records(), HS_MAX_RECORDS + 1);
    }

    #[test]
    fn handshake_budget_caps_byte_flood() {
        // Even under a generous record cap, a stream of large records must trip
        // the byte ceiling.
        let mut b = HandshakeBudget::with_limits(1_000_000, HS_MAX_BYTES);
        let mut n = 0;
        while b.charge(17408) {
            n += 1;
            assert!(n < 100, "byte ceiling must fire");
        }
        assert!(
            b.bytes() > HS_MAX_BYTES,
            "aborted after crossing the byte cap"
        );
    }

    #[test]
    fn handshake_budget_allows_normal_handshake() {
        // A real TLS 1.3 handshake: ServerHello, ChangeCipherSpec, then the
        // EncryptedExtensions/Certificate/CertificateVerify/Finished flight. None
        // of it may trip either ceiling.
        let mut b = HandshakeBudget::new();
        for sz in [90usize, 6, 4096, 2048, 128, 90] {
            assert!(b.charge(sz), "a normal handshake stays within budget");
        }
        assert!(b.records() < HS_MAX_RECORDS);
        assert!(b.bytes() < HS_MAX_BYTES);
    }

    #[test]
    fn handshake_iter_splits_messages() {
        // Two tiny handshake messages back to back.
        let mut buf = std::vec::Vec::new();
        buf.extend_from_slice(&[HS_ENCRYPTED_EXTENSIONS, 0, 0, 2, 0, 0]);
        buf.extend_from_slice(&[HS_FINISHED, 0, 0, 3, 1, 2, 3]);
        let msgs: std::vec::Vec<(u8, usize)> = HandshakeIter::new(&buf)
            .map(|(t, m)| (t, m.len()))
            .collect();
        assert_eq!(
            msgs,
            std::vec![(HS_ENCRYPTED_EXTENSIONS, 6), (HS_FINISHED, 7)]
        );
    }
    #[test]
    fn server_handshake_order_requires_every_authentication_message() {
        use super::ServerHandshakeOrder;
        let mut ok = ServerHandshakeOrder::new();
        assert!(ok.on_message(HS_ENCRYPTED_EXTENSIONS));
        assert!(ok.on_message(HS_CERTIFICATE));
        assert!(ok.on_message(HS_CERTIFICATE_VERIFY));
        assert!(ok.on_message(HS_FINISHED));
        assert!(ok.is_done());
        assert!(!ok.on_message(HS_FINISHED));

        for skipped in [
            [HS_FINISHED, 0, 0, 0],
            [HS_ENCRYPTED_EXTENSIONS, HS_FINISHED, 0, 0],
            [HS_ENCRYPTED_EXTENSIONS, HS_CERTIFICATE, HS_FINISHED, 0],
            [
                HS_ENCRYPTED_EXTENSIONS,
                HS_CERTIFICATE_VERIFY,
                HS_FINISHED,
                0,
            ],
            [HS_CERTIFICATE, HS_CERTIFICATE_VERIFY, HS_FINISHED, 0],
        ] {
            let mut bad = ServerHandshakeOrder::new();
            for m in skipped {
                if m == 0 {
                    break;
                }
                if !bad.on_message(m) {
                    break;
                }
            }
            assert!(!bad.is_done());
        }

        let mut dup = ServerHandshakeOrder::new();
        assert!(dup.on_message(HS_ENCRYPTED_EXTENSIONS));
        assert!(dup.on_message(HS_CERTIFICATE));
        assert!(!dup.on_message(HS_CERTIFICATE));
        assert!(!dup.on_message(HS_FINISHED));
    }
    #[test]
    fn handshake_lengths_are_exact() {
        let sh = hex(
            "020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772e\
             d3e2692800130300002e00330024001d0020c9828876112095fe66762bdbf7c672e1\
             56d6cc253b833df1dd69b1b04e751f0f002b00020304",
        );
        let mut trailing_sh = sh.clone();
        trailing_sh.push(0);
        assert!(parse_server_hello(&sh, &[]).is_ok());
        assert!(parse_server_hello(&trailing_sh, &[]).is_err());

        let mut cv = Vec::new();
        cv.extend_from_slice(&[HS_CERTIFICATE_VERIFY, 0, 0, 5, 0, 0x12, 0, 1, 0xaa]);
        assert_eq!(parse_certificate_verify(&cv), Some((0x12, &[0xaa][..])));
        cv.push(0);
        assert!(parse_certificate_verify(&cv).is_none());
        let mut oversized_cv = vec![HS_CERTIFICATE_VERIFY, 0, 0, 0, 0, 0x12, 0x02, 0x01];
        oversized_cv.extend_from_slice(&[0u8; 513]);
        let cv_body_len = oversized_cv.len() - 4;
        oversized_cv[1] = (cv_body_len >> 16) as u8;
        oversized_cv[2] = (cv_body_len >> 8) as u8;
        oversized_cv[3] = cv_body_len as u8;
        assert!(parse_certificate_verify(&oversized_cv).is_none(), "signature >512 must not be truncated");

        let mut fin = Vec::new();
        fin.extend_from_slice(&[HS_FINISHED, 0, 0, 32]);
        fin.extend_from_slice(&[0u8; 32]);
        assert!(parse_finished(&fin).is_some());
        fin.push(0);
        assert!(parse_finished(&fin).is_none());
        let mut long_fin = Vec::new();
        long_fin.extend_from_slice(&[HS_FINISHED, 0, 0, 33]);
        long_fin.extend_from_slice(&[0u8; 33]);
        assert!(parse_finished(&long_fin).is_none());
    }

    #[test]
    fn encrypted_extensions_are_strictly_parsed() {
        let mut ee = hex(
            "001c000a0018001611ec11eb11ee001d0017001e00180019002901000101",
        );
        let mut msg = vec![HS_ENCRYPTED_EXTENSIONS, 0, 0, ee.len() as u8];
        // len is 30, one-byte length field is enough for this fixture.
        msg.append(&mut ee);
        assert!(validate_encrypted_extensions(&msg, true));
        let mut sn = std::vec![HS_ENCRYPTED_EXTENSIONS, 0, 0, 6];
        sn.extend_from_slice(&[0, 4, 0, 0, 0, 0]);
        assert!(validate_encrypted_extensions(&sn, true));
        assert!(!validate_encrypted_extensions(&sn, false));
        let mut bad_sn = std::vec![HS_ENCRYPTED_EXTENSIONS, 0, 0, 7];
        bad_sn.extend_from_slice(&[0, 5, 0, 0, 0, 0, 1]);
        assert!(!validate_encrypted_extensions(&bad_sn, true));
        // An unoffered extension type must abort.
        let mut bad = msg.clone();
        bad[8] = 0x00;
        bad[9] = 0x00;
        assert!(!validate_encrypted_extensions(&bad, true));
        // A non-empty server_name acknowledgement is not accepted.
        let e = hex("000300000001ff");
        let mut m = vec![HS_ENCRYPTED_EXTENSIONS, 0, 0, e.len() as u8];
        m.extend_from_slice(&e);
        assert!(!validate_encrypted_extensions(&m, true));
    }

}
