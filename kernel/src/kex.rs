//! Single-use client shares for TLS 1.3 and RFC 10024.

use crate::{
    ecdh_p384, mlkem,
    tls::{
        Alert, ClientShares, KeySchedule, GROUP_SECP384R1, GROUP_X25519, GROUP_X25519_MLKEM768,
        HYBRID_SERVER_LEN,
    },
    x25519,
    zeroize::{bytes, Zeroizing},
};

pub struct Exchange {
    x: [u8; 32],
    hybrid_x: [u8; 32],
    scalar: [u8; 48],
    dk: [u8; 2400],
    ready: bool,
}

impl Default for Exchange {
    fn default() -> Self {
        Self {
            x: [0; 32],
            hybrid_x: [0; 32],
            scalar: [0; 48],
            dk: [0; 2400],
            ready: false,
        }
    }
}

impl Exchange {
    fn clear(&mut self) {
        self.ready = false;
        bytes(&mut self.x);
        bytes(&mut self.hybrid_x);
        bytes(&mut self.scalar);
        bytes(&mut self.dk);
    }

    pub fn prepare(&mut self, draw: impl FnMut(&mut [u8; 32]) -> bool) -> Option<ClientShares> {
        let result = self.generate(draw);
        if result.is_none() {
            self.clear();
        }
        result
    }

    fn generate(&mut self, mut draw: impl FnMut(&mut [u8; 32]) -> bool) -> Option<ClientShares> {
        let mut block = Zeroizing::new([0; 32]);
        let mut seed = Zeroizing::new([0; 64]);
        if self.ready || !draw(&mut self.x) || !draw(&mut self.hybrid_x) || !draw(&mut block) {
            return None;
        }
        self.scalar[..32].copy_from_slice(&block[..]);
        if !draw(&mut block) {
            return None;
        }
        self.scalar[32..].copy_from_slice(&block[..16]);
        for part in seed.as_chunks_mut::<32>().0 {
            if !draw(part) {
                return None;
            }
        }
        let x25519 = x25519::x25519_base(&self.x);
        let hx = x25519::x25519_base(&self.hybrid_x);
        let mut hybrid = [0u8; 1216];
        let (ek, suffix) = hybrid.split_at_mut(1184);
        if x25519 == hx || !mlkem::keygen(&seed, ek.try_into().ok()?, &mut self.dk) {
            return None;
        }
        suffix.copy_from_slice(&hx);
        // Abort the handshake on a rejected scalar, never reduce it modulo n.
        let p384 = ecdh_p384::public_key(&self.scalar)?;
        self.ready = true;
        Some(ClientShares {
            hybrid,
            x25519,
            p384,
        })
    }

    /// Consume the entire offer even for a malformed or unsolicited share.
    pub fn finish(
        &mut self,
        group: u16,
        peer: &[u8],
        schedule: &mut KeySchedule,
    ) -> Result<(), Alert> {
        let mut ikm = Zeroizing::new([0; 64]);
        let len = self.agree(group, peer, &mut ikm);
        self.clear();
        let n = len.inspect_err(|_| schedule.clear())?;
        schedule.derive_handshake(&ikm[..n]);
        Ok(())
    }

    fn agree(&self, group: u16, peer: &[u8], out: &mut [u8; 64]) -> Result<usize, Alert> {
        use Alert::{IllegalParameter, InternalError};
        if !self.ready {
            return Err(InternalError);
        }
        match group {
            GROUP_SECP384R1 => {
                let secret = (&mut out[..48]).try_into().map_err(|_| InternalError)?;
                ecdh_p384::shared_secret(&self.scalar, peer, secret)
                    .then_some(48)
                    .ok_or(IllegalParameter)
            }
            GROUP_X25519 => {
                x_shared(&self.x, peer, &mut out[..32]).ok_or(IllegalParameter)?;
                Ok(32)
            }
            GROUP_X25519_MLKEM768 if peer.len() == HYBRID_SERVER_LEN => {
                let (ct, x) = peer.split_at(1088);
                let (kem, shared) = out.split_at_mut(32);
                x_shared(&self.hybrid_x, x, shared).ok_or(IllegalParameter)?;
                mlkem::decapsulate(
                    &self.dk,
                    ct.try_into().map_err(|_| IllegalParameter)?,
                    kem.try_into().map_err(|_| InternalError)?,
                )
                .then_some(64)
                .ok_or(InternalError)
            }
            _ => Err(IllegalParameter),
        }
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        self.clear();
    }
}

fn x_shared(scalar: &[u8; 32], peer: &[u8], out: &mut [u8]) -> Option<()> {
    let shared = Zeroizing::new(x25519::x25519(scalar, peer.try_into().ok()?));
    if shared.iter().fold(0, |acc, b| acc | b) == 0 {
        return None;
    }
    out.copy_from_slice(&shared[..]);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> [u8; 32] {
        core::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
    }

    fn cleared(ex: &Exchange) {
        assert!(!ex.ready);
        assert_eq!(ex.x, [0; 32]);
        assert_eq!(ex.hybrid_x, [0; 32]);
        assert_eq!(ex.scalar, [0; 48]);
        assert_eq!(ex.dk, [0; 2400]);
    }

    #[test]
    fn every_draw_must_succeed_and_x_shares_must_be_distinct() {
        for fail in 0..=6 {
            let mut calls = 0;
            let mut ex = Exchange::default();
            assert!(ex
                .prepare(|b| {
                    b.fill(31);
                    calls += 1;
                    calls != fail
                })
                .is_none());
            assert_eq!(calls, if fail == 0 { 6 } else { fail });
            cleared(&ex);
        }
    }

    #[test]
    fn invalid_share_or_all_zero_aborts_both_x_paths_without_retry() {
        for (group, len) in [(29, 32), (4588, 1120), (4588, 1119), (24, 97), (23, 65)] {
            let mut ex = Exchange {
                x: [7; 32],
                hybrid_x: [9; 32],
                scalar: [42; 48],
                dk: [8; 2400],
                ready: true,
            };
            let mut ks = KeySchedule::new();
            ks.handshake.fill(1);
            assert_eq!(
                ex.finish(group, &[0; 1120][..len], &mut ks),
                Err(Alert::IllegalParameter)
            );
            assert_eq!(ks.handshake, [0; 32]);
            cleared(&ex);
            assert_eq!(
                ex.finish(29, &x25519::BASEPOINT, &mut ks),
                Err(Alert::InternalError)
            );
        }
    }

    #[test]
    fn implicit_rejection_derives_keys_but_a_damaged_local_key_is_fatal() {
        let mut share = [0; HYBRID_SERVER_LEN];
        share[1088..].copy_from_slice(&x25519::BASEPOINT);
        for damaged in [false, true] {
            let mut ex = Exchange::default();
            let mut draw = 1;
            ex.prepare(|buf| {
                buf.fill(draw);
                draw += 1;
                true
            })
            .unwrap();
            let mut ks = KeySchedule::new();
            ks.handshake.fill(42);
            if damaged {
                ex.dk[2336] ^= 1;
            }
            let result = ex.finish(GROUP_X25519_MLKEM768, &share, &mut ks);
            cleared(&ex);
            if damaged {
                assert_eq!(result, Err(Alert::InternalError));
                assert_eq!(ks.handshake, [0; 32]);
            } else {
                assert_eq!(result, Ok(()));
                assert_ne!(ks.handshake, [0; 32]);
                assert_ne!(ks.handshake, [42; 32]);
            }
        }
    }

    #[test]
    fn hybrid_schedule_openssl_mlkem_rfc7748_and_external_hkdf() {
        let kg = include_bytes!("../../logic/testdata/mlkem/keygen-26.bin");
        let enc = include_bytes!("../../logic/testdata/mlkem/encap-26.bin");
        let alice = h("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let bob = h("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let mut draws = [
            [11; 32],
            alice,
            [1; 32],
            [2; 32],
            kg[..32].try_into().unwrap(),
            kg[32..64].try_into().unwrap(),
        ]
        .into_iter();
        let mut ex = Exchange::default();
        let shares = ex
            .prepare(|b| {
                *b = draws.next().unwrap();
                true
            })
            .unwrap();
        assert_eq!(shares.hybrid[..1184], kg[64..1248]);
        assert_eq!(
            shares.hybrid[1184..],
            h("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
        assert_ne!(shares.x25519, shares.hybrid[1184..]);
        let mut peer = [0; 1120];
        let mut ss = [0; 32];
        assert!(mlkem::encapsulate(
            shares.hybrid[..1184].try_into().unwrap(),
            enc[..32].try_into().unwrap(),
            (&mut peer[..1088]).try_into().unwrap(),
            &mut ss
        ));
        assert_eq!(
            ss,
            h("b24631e2cfb0c2439a618864d3ad4076a7612858e562292d59b27d7eb99da3b0")
        );
        assert_eq!(
            crate::sha2::sha256(&peer[..1088]),
            h("79375a7710409aec15dcdb6c4c4c0669f868fa93fb69c7d39498b729225b9937")
        );
        peer[1088..].copy_from_slice(&bob);
        let mut ks = KeySchedule::new();
        assert_eq!(ex.finish(4588, &peer, &mut ks), Ok(()));
        cleared(&ex);
        assert_eq!(
            ks.handshake,
            h("9f7d4345705021978fdca8c002c17a8b07e1af71556771878dc530c5317dcd44")
        );
        let th = crate::sha2::sha256(b"aurora hybrid schedule");
        assert_eq!(
            ks.client_hs_traffic(&th),
            h("eeb8ee87ba3a0b23455cd2210371f267a8b087073f19460e74d101dac8e185e9")
        );
        assert_eq!(ex.finish(4588, &peer, &mut ks), Err(Alert::InternalError));
    }
}
