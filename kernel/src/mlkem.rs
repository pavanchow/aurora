//! ML-KEM-768, FIPS 203. Entropy and the lifetime of input and output buffers belong to the caller.

#[path = "mlkem/keccak.rs"]
mod keccak;
#[path = "mlkem/poly.rs"]
mod poly;
#[cfg(test)]
#[path = "mlkem/tests.rs"]
mod tests;

use crate::zeroize::{self, Zeroizing};
use poly::Poly;

const K: usize = 3;
const POLY_BYTES: usize = 384;
const VECTOR_BYTES: usize = POLY_BYTES * K;
const U_BYTES: usize = 320;

fn noise_vector(seed: &[u8], vector: &mut [Poly; K]) {
    for (i, p) in vector.iter_mut().enumerate() {
        p.noise(seed, i as u8);
        p.ntt();
    }
}

/// FIPS 203 Algorithm 16. The kernel supplies fresh, independent d || z.
pub fn keygen(seed: &[u8; 64], ek: &mut [u8; 1184], dk: &mut [u8; 2400]) -> bool {
    let mut expanded = Zeroizing::new([0; 64]);
    keccak::sha3_512(&[&seed[..32], &[K as u8]], &mut expanded);
    let (rho, sigma) = expanded.split_at(32);
    let mut s = [const { Poly::zero() }; K];
    noise_vector(sigma, &mut s);

    let mut a = Poly::zero();
    for (i, dst) in ek[..VECTOR_BYTES]
        .as_chunks_mut::<POLY_BYTES>()
        .0
        .iter_mut()
        .enumerate()
    {
        let mut t = Poly::zero();
        t.noise(sigma, (K + i) as u8);
        t.ntt();
        for (j, sj) in s.iter().enumerate() {
            if !a.matrix_entry(rho, i, j) {
                zeroize::bytes(ek);
                zeroize::bytes(dk);
                return false;
            }
            t.add_product(&a, sj);
        }
        t.encode::<12>(dst);
    }
    ek[VECTOR_BYTES..].copy_from_slice(rho);
    let (secret, tail) = dk.split_at_mut(VECTOR_BYTES);
    for (si, dst) in s.iter().zip(secret.as_chunks_mut::<POLY_BYTES>().0) {
        si.encode::<12>(dst);
    }
    let (public, tail) = tail.split_at_mut(ek.len());
    public.copy_from_slice(ek);
    let mut h = Zeroizing::new([0; 32]);
    keccak::sha3_256(ek, &mut h);
    tail[..32].copy_from_slice(&h[..]);
    tail[32..].copy_from_slice(&seed[32..]);
    true
}

fn encrypt(ek: &[u8], m: &[u8; 32], coins: &[u8], ct: &mut [u8; 1088]) -> bool {
    let (t, rho) = ek.split_at(VECTOR_BYTES);
    let (c1, c2) = ct.split_at_mut(K * U_BYTES);
    let mut y = [const { Poly::zero() }; K];
    noise_vector(coins, &mut y);

    let mut tmp = Poly::zero();
    let mut v = Poly::zero();
    for (i, dst) in c1.as_chunks_mut::<U_BYTES>().0.iter_mut().enumerate() {
        let mut u = Poly::zero();
        for (j, yj) in y.iter().enumerate() {
            if !tmp.matrix_entry(rho, j, i) {
                return false;
            }
            u.add_product(&tmp, yj);
        }
        u.inverse_ntt();
        tmp.noise(coins, (K + i) as u8);
        u.add(&tmp);
        u.encode::<10>(dst);

        tmp.decode::<12>(&t[i * POLY_BYTES..(i + 1) * POLY_BYTES]);
        v.add_product(&tmp, &y[i]);
    }
    v.inverse_ntt();
    tmp.noise(coins, (2 * K) as u8);
    v.add(&tmp);
    tmp.decode::<1>(m);
    v.add(&tmp);
    v.encode::<4>(c2);
    true
}

fn decrypt(s: &[u8], ct: &[u8; 1088], m: &mut [u8; 32]) {
    let (c1, c2) = ct.split_at(K * U_BYTES);
    let mut w = Poly::zero();
    let mut u = Poly::zero();
    let mut si = Poly::zero();
    for (secret, ciphertext) in s
        .as_chunks::<POLY_BYTES>()
        .0
        .iter()
        .zip(c1.as_chunks::<U_BYTES>().0)
    {
        si.decode::<12>(secret);
        u.decode::<10>(ciphertext);
        u.ntt();
        w.add_product(&si, &u);
    }
    w.inverse_ntt();
    let mut v = Poly::zero();
    v.decode::<4>(c2);
    v.sub(&w);
    v.encode::<1>(m);
}

/// FIPS 203 Algorithm 17 with the §7.2 public key check. The kernel supplies fresh m.
#[cfg_attr(target_os = "none", allow(dead_code))]
pub fn encapsulate(ek: &[u8; 1184], m: &[u8; 32], ct: &mut [u8; 1088], ss: &mut [u8; 32]) -> bool {
    if !poly::canonical(&ek[..VECTOR_BYTES]) {
        zeroize::bytes(ct);
        zeroize::bytes(ss);
        return false;
    }
    let mut h = Zeroizing::new([0; 32]);
    let mut kr = Zeroizing::new([0; 64]);
    keccak::sha3_256(ek, &mut h);
    keccak::sha3_512(&[m, &h[..]], &mut kr);
    if !encrypt(ek, m, &kr[32..], ct) {
        zeroize::bytes(ct);
        zeroize::bytes(ss);
        return false;
    }
    ss.copy_from_slice(&kr[..32]);
    true
}

fn mismatch_mask(a: &[u8], b: &[u8]) -> u8 {
    debug_assert_eq!(a.len(), b.len());
    let mut diff = 0;
    for (&x, &y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    (u16::from(diff).wrapping_neg() >> 8) as u8
}

#[inline(never)]
fn select_secret(
    actual: &[u8; 1088],
    expected: &[u8; 1088],
    candidate: &[u8],
    fallback: &[u8; 32],
    ss: &mut [u8; 32],
) {
    let mask = Zeroizing::new([mismatch_mask(actual, expected)]);
    // SAFETY: the live byte is read opaquely so both candidate loads survive optimization.
    let reject = unsafe { core::ptr::read_volatile(&mask[0]) };
    for i in 0..32 {
        ss[i] = candidate[i] ^ ((candidate[i] ^ fallback[i]) & reject);
    }
}

/// FIPS 203 Algorithm 18. Ciphertext mismatch returns true and selects J(z || ct).
pub fn decapsulate(dk: &[u8; 2400], ct: &[u8; 1088], ss: &mut [u8; 32]) -> bool {
    let (s, tail) = dk.split_at(VECTOR_BYTES);
    let (ek, tail) = tail.split_at(1184);
    let (h, z) = tail.split_at(32);
    let mut hash = Zeroizing::new([0; 32]);
    keccak::sha3_256(ek, &mut hash);
    let valid = poly::canonical(s)
        & poly::canonical(&ek[..VECTOR_BYTES])
        & (mismatch_mask(h, &hash[..]) == 0);
    if !valid {
        zeroize::bytes(ss);
        return false;
    }

    let mut m = Zeroizing::new([0; 32]);
    let mut kr = Zeroizing::new([0; 64]);
    let mut fallback = Zeroizing::new([0; 32]);
    let mut expected = Zeroizing::new([0; 1088]);
    decrypt(s, ct, &mut m);
    keccak::sha3_512(&[&m[..], h], &mut kr);
    keccak::shake256(&[z, ct], &mut fallback[..]);
    if !encrypt(ek, &m, &kr[32..], &mut expected) {
        zeroize::bytes(ss);
        return false;
    }
    select_secret(ct, &expected, &kr[..32], &fallback, ss);
    true
}
