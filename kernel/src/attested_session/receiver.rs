//! RFC 9180 base mode, X25519/HKDF-SHA256/ChaCha20-Poly1305, sequence zero.

use crate::{crypto, sha2, tls, x25519, zeroize::Zeroizing};

const KEM: &[u8] = b"KEM\x00\x20";
const SUITE: &[u8] = b"HPKE\x00\x20\x00\x01\x00\x03";

fn extract(salt: &[u8], suite: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut h = sha2::HmacSha256::new(salt);
    for part in [b"HPKE-v1", suite, label, ikm] {
        h.update(part);
    }
    Zeroizing::new(h.finalize())
}

fn expand<const N: usize>(
    prk: &[u8; 32],
    suite: &[u8],
    label: &[u8],
    context: &[u8],
) -> Option<Zeroizing<[u8; N]>> {
    let mut info = [0; 96];
    let mut n = 0;
    for part in [
        &(N as u16).to_be_bytes()[..],
        b"HPKE-v1",
        suite,
        label,
        context,
    ] {
        info.get_mut(n..n + part.len())?.copy_from_slice(part);
        n += part.len();
    }
    let mut out = Zeroizing::new([0; N]); // CodeQL reviewed false positive: output buffer overwritten by hkdf_expand; the returned shared secret (not this initializer) is the HPKE KDF salt
    tls::hkdf_expand(prk, &info[..n], &mut out[..]).then_some(out)
}

fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

pub(super) fn receive(
    private: &[u8; 32],
    public: &[u8; 32],
    mut next: impl FnMut() -> Option<u8>,
) -> Option<[u8; 32]> {
    let mut digest = [0; 32];
    let mut enc = [0; 32];
    let mut token = Zeroizing::new([0; 32]);
    let mut tag = [0; 16];
    for field in [&mut digest[..], &mut enc, &mut token[..], &mut tag] {
        for b in field {
            *b = nibble(next()?)? << 4 | nibble(next()?)?;
        }
    }
    if next()? != b'\n' {
        return None;
    }

    let dh = Zeroizing::new(x25519::x25519(private, &enc));
    if dh.iter().fold(0, |acc, b| acc | b) == 0 {
        return None;
    }
    let mut kem_context = [0; 64];
    kem_context[..32].copy_from_slice(&enc);
    kem_context[32..].copy_from_slice(public);
    let prk = extract(&[], KEM, b"eae_prk", &dh[..]);
    let shared = expand::<32>(&prk, KEM, b"shared_secret", &kem_context)?;

    let mut context = [0; 65];
    context[1..33].copy_from_slice(&extract(&[], SUITE, b"psk_id_hash", &[])[..]);
    context[33..].copy_from_slice(&extract(&[], SUITE, b"info_hash", &digest)[..]);
    let secret = extract(&shared[..], SUITE, b"secret", &[]);
    let key = expand(&secret, SUITE, b"key", &context)?;
    let nonce = expand(&secret, SUITE, b"base_nonce", &context)?;
    if !crypto::aead_open(&key, &nonce, &[], &mut token[..], &tag) {
        return None;
    }
    Some(sha2::hmac_sha256(&token[..], &digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Go crypto/hpke.Seal with a synthetic 0x42 token and the digest as info.
    const LINE: &str = concat!(
        "8f9728bc31a2fd067b76e3e662c6c109bfcd37b746bf381ae10b8e6e5efc28bd",
        "e555131f935e7bb6f2cf614a761d661f40ddac7ef3869b22709237016de0487e",
        "601a01d54978b997ae0ec3e2a29c2efb1ca72f3bd2cc8a91b8a6fff50d42aa7c",
        "de5d9470cb107afa3cd6494f9607c0eb\n",
    );
    const PRIVATE: [u8; 32] = [0x41; 32];

    #[test]
    fn opens_go_hpke_and_returns_exactly_one_proof() {
        let public = x25519::x25519_base(&PRIVATE);
        let mut input = LINE.bytes().chain(LINE.bytes());
        let expected = "838af133879bdaf8041a11c38662ebab89793b9db4fcdcb5442b2a3e0e7845f9";
        let proof = receive(&PRIVATE, &public, || input.next()).unwrap();
        assert_eq!(
            proof,
            core::array::from_fn(|i| {
                u8::from_str_radix(&expected[i * 2..i * 2 + 2], 16).unwrap()
            })
        );
        assert_eq!(input.count(), LINE.len());
    }

    #[test]
    fn rejects_wrong_key_mutated_fields_and_bad_framing() {
        let public = x25519::x25519_base(&PRIVATE);
        let check = |line: &[u8]| {
            let mut bytes = line.iter().copied();
            assert!(receive(&PRIVATE, &public, || bytes.next()).is_none());
        };
        let other = [0x51; 32];
        let mut bytes = LINE.bytes();
        assert!(receive(&other, &x25519::x25519_base(&other), || bytes.next()).is_none());
        for i in [0, 64, 128, 192] {
            let mut line = LINE.as_bytes().to_owned();
            line[i] = b'1';
            check(&line);
        }
        let mut line = LINE.as_bytes().to_owned();
        line[64..128].fill(b'0');
        check(&line);
        for n in 0..LINE.len() {
            check(&LINE.as_bytes()[..n]);
        }
        for (i, c) in [(1, b'F'), (2, b' '), (4, b'\n'), (224, b'\r'), (224, b'0')] {
            let mut line = LINE.as_bytes().to_owned();
            line[i] = c;
            check(&line);
        }
    }
}
