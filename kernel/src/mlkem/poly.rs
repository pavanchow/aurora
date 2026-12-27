//! FIPS 203 §§4.2–4.3. Every stored coefficient is a canonical residue.

use super::keccak;
use crate::zeroize::{self, Zeroizing};
use core::mem::size_of_val;

const Q: u16 = 3329;
const N: usize = 256;
const SAMPLE_BYTES: usize = 280 * 3;

fn reduce_once(x: u16) -> u16 {
    let diff = x.wrapping_sub(Q);
    diff.wrapping_add((diff >> 15).wrapping_neg() & Q)
}

fn add(a: u16, b: u16) -> u16 {
    reduce_once(a + b)
}

fn sub(a: u16, b: u16) -> u16 {
    reduce_once(a + Q - b)
}

fn div_q(x: u32) -> u32 {
    // x < q² and q³ < 2^36, so rounding the reciprocal up adds less than 1/q.
    const RECIP: u64 = (1u64 << 36).div_ceil(Q as u64);
    ((u64::from(x) * RECIP) >> 36) as u32
}

fn mul(a: u16, b: u16) -> u16 {
    let product = u32::from(a) * u32::from(b);
    (product - div_q(product) * u32::from(Q)) as u16
}

fn compress<const D: usize>(x: u16) -> u16 {
    let numerator = (u32::from(x) << D) + u32::from(Q / 2);
    div_q(numerator) as u16 & ((1 << D) - 1)
}

fn decompress<const D: usize>(x: u16) -> u16 {
    ((u32::from(x) * u32::from(Q) + (1 << (D - 1))) >> D) as u16
}

const fn bit_reversed_powers(mut power: u32, base: u32) -> [u16; N / 2] {
    let mut roots = [0; N / 2];
    let mut i = 0;
    while i < N / 2 {
        let j = (i as u8).reverse_bits() >> 1;
        roots[j as usize] = power as u16;
        power = power * base % Q as u32;
        i += 1;
    }
    roots
}

const ZETAS: [u16; N / 2] = bit_reversed_powers(1, 17);
const GAMMAS: [u16; N / 2] = bit_reversed_powers(17, 17 * 17);

fn pair(bytes: &[u8; 3]) -> (u16, u16) {
    let a = u16::from(bytes[0]) | (u16::from(bytes[1] & 15) << 8);
    let b = u16::from(bytes[1] >> 4) | (u16::from(bytes[2]) << 4);
    (a, b)
}

pub(super) fn canonical(bytes: &[u8]) -> bool {
    let mut bad = 0;
    for chunk in bytes.as_chunks::<3>().0 {
        let (a, b) = pair(chunk);
        bad |= (Q - 1).wrapping_sub(a) | (Q - 1).wrapping_sub(b);
    }
    bad >> 15 == 0
}

pub(super) struct Poly([u16; N]);

impl Drop for Poly {
    fn drop(&mut self) {
        let len = size_of_val(&self.0);
        // SAFETY: this exclusive u16 array contains no padding and accepts all-zero bytes.
        let bytes = unsafe { core::slice::from_raw_parts_mut(self.0.as_mut_ptr().cast(), len) };
        zeroize::bytes(bytes);
    }
}

impl Poly {
    pub(super) const fn zero() -> Self {
        Self([0; N])
    }

    pub(super) fn add(&mut self, other: &Self) {
        for (x, y) in self.0.iter_mut().zip(&other.0) {
            *x = add(*x, *y);
        }
    }

    pub(super) fn sub(&mut self, other: &Self) {
        for (x, y) in self.0.iter_mut().zip(&other.0) {
            *x = sub(*x, *y);
        }
    }

    pub(super) fn encode<const D: usize>(&self, out: &mut [u8]) {
        debug_assert_eq!(out.len(), N * D / 8);
        let mut bits = 0u32;
        let mut used = 0;
        let mut pos = 0;
        for &x in &self.0 {
            let code = if D == 12 { x } else { compress::<D>(x) };
            bits |= u32::from(code) << used;
            used += D;
            while used >= 8 {
                out[pos] = bits as u8;
                bits >>= 8;
                used -= 8;
                pos += 1;
            }
        }
    }

    pub(super) fn decode<const D: usize>(&mut self, input: &[u8]) {
        debug_assert_eq!(input.len(), N * D / 8);
        let mut bits = 0u32;
        let mut used = 0;
        let mut pos = 0;
        for x in &mut self.0 {
            while used < D {
                bits |= u32::from(input[pos]) << used;
                used += 8;
                pos += 1;
            }
            let code = bits as u16 & ((1 << D) - 1);
            bits >>= D;
            used -= D;
            *x = if D == 12 { code } else { decompress::<D>(code) };
        }
    }

    pub(super) fn noise(&mut self, seed: &[u8], nonce: u8) {
        let mut stream = Zeroizing::new([0; 128]);
        keccak::shake256(&[seed, &[nonce]], &mut stream[..]);
        for (i, x) in self.0.iter_mut().enumerate() {
            let bits = u16::from(stream[i / 2] >> (4 * (i % 2)));
            let a = (bits & 1) + ((bits >> 1) & 1);
            let b = ((bits >> 2) & 1) + ((bits >> 3) & 1);
            *x = sub(a, b);
        }
    }

    pub(super) fn matrix_entry(&mut self, rho: &[u8], row: usize, col: usize) -> bool {
        let mut stream = Zeroizing::new([0; SAMPLE_BYTES]);
        keccak::shake128(&[rho, &[col as u8, row as u8]], &mut stream[..]);
        self.sample_public(&stream)
    }

    fn sample_public(&mut self, stream: &[u8; SAMPLE_BYTES]) -> bool {
        let mut n = 0;
        for chunk in stream.as_chunks::<3>().0 {
            let (a, b) = pair(chunk);
            for value in [a, b] {
                if value < Q {
                    self.0[n] = value;
                    n += 1;
                    if n == N {
                        return true;
                    }
                }
            }
        }
        false
    }

    pub(super) fn ntt(&mut self) {
        let mut i = 1;
        for len in [128, 64, 32, 16, 8, 4, 2] {
            for block in self.0.chunks_mut(2 * len) {
                let zeta = ZETAS[i];
                i += 1;
                for j in 0..len {
                    let t = mul(zeta, block[j + len]);
                    block[j + len] = sub(block[j], t);
                    block[j] = add(block[j], t);
                }
            }
        }
    }

    pub(super) fn inverse_ntt(&mut self) {
        let mut i = 127;
        for len in [2, 4, 8, 16, 32, 64, 128] {
            for block in self.0.chunks_mut(2 * len) {
                let zeta = ZETAS[i];
                i -= 1;
                for j in 0..len {
                    let t = block[j];
                    block[j] = add(t, block[j + len]);
                    block[j + len] = mul(zeta, sub(block[j + len], t));
                }
            }
        }
        for x in &mut self.0 {
            *x = mul(*x, 3303);
        }
    }

    pub(super) fn add_product(&mut self, a: &Self, b: &Self) {
        for (i, &gamma) in GAMMAS.iter().enumerate() {
            let j = 2 * i;
            let (a0, a1) = (a.0[j], a.0[j + 1]);
            let (b0, b1) = (b.0[j], b.0[j + 1]);
            let low = add(mul(a0, b0), mul(gamma, mul(a1, b1)));
            let high = add(mul(a0, b1), mul(a1, b0));
            self.0[j] = add(self.0[j], low);
            self.0[j + 1] = add(self.0[j + 1], high);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_reciprocal_matches_integer_division() {
        let q = u32::from(Q);
        for x in 0..q * q {
            assert_eq!(div_q(x), x / q);
        }
    }

    #[test]
    fn compression_rounds_every_residue() {
        fn check<const D: usize>() {
            let q = u32::from(Q);
            let scale = 1 << D;
            for x in 0..q {
                let expected = (x * scale + q / 2) / q % scale;
                assert_eq!(compress::<D>(x as u16), expected as u16);
            }
            for x in 0..scale {
                let expected = (x * q + scale / 2) / scale;
                assert_eq!(decompress::<D>(x as u16), expected as u16);
            }
        }
        check::<1>();
        check::<4>();
        check::<10>();
    }

    #[test]
    fn ntt_product_matches_negacyclic_convolution() {
        let mut a = Poly(core::array::from_fn(|i| (i * 17 % usize::from(Q)) as u16));
        let mut b = Poly(core::array::from_fn(|i| (i * i % usize::from(Q)) as u16));
        let mut expected = [0i64; N];
        for (i, &x) in a.0.iter().enumerate() {
            for (j, &y) in b.0.iter().enumerate() {
                let product = i64::from(x) * i64::from(y);
                if i + j < N {
                    expected[i + j] += product;
                } else {
                    expected[i + j - N] -= product;
                }
            }
        }
        a.ntt();
        b.ntt();
        let mut c = Poly::zero();
        c.add_product(&a, &b);
        c.inverse_ntt();
        assert_eq!(c.0, expected.map(|x| x.rem_euclid(i64::from(Q)) as u16));
    }

    #[test]
    fn sample_ntt_handles_the_last_draw_and_exhaustion() {
        let mut p = Poly::zero();
        let mut stream = [0xff; SAMPLE_BYTES];
        stream[..127 * 3].fill(0);
        stream[SAMPLE_BYTES - 3..].copy_from_slice(&[0x01, 0xf0, 0xff]);
        assert!(!p.sample_public(&stream));
        stream[SAMPLE_BYTES - 3..].copy_from_slice(&[0x01, 0x00, 0xd0]);
        assert!(p.sample_public(&stream));
        assert_eq!(p.0[254..], [1, Q - 1]);
    }
}
