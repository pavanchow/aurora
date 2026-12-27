//! P-384 ECDHE for TLS 1.3. The caller owns entropy and the scalar's lifetime.

use crate::zeroize;

const P: [u64; 6] = [
    0x00000000ffffffff,
    0xffffffff00000000,
    0xfffffffffffffffe,
    u64::MAX,
    u64::MAX,
    u64::MAX,
];
const ORDER: [u64; 6] = [
    0xecec196accc52973,
    0x581a0db248b0a77a,
    0xc7634d81f4372ddf,
    u64::MAX,
    u64::MAX,
    u64::MAX,
];

struct Words<const N: usize>([u64; N]);

impl<const N: usize> Drop for Words<N> {
    fn drop(&mut self) {
        // SAFETY: the exclusively borrowed array contains only initialized, padding-free u64s.
        let bytes = unsafe {
            core::slice::from_raw_parts_mut(self.0.as_mut_ptr().cast(), N * size_of::<u64>())
        };
        zeroize::bytes(bytes);
    }
}

type F = Words<6>;

// Montgomery residues, R = 2^384.
const ONE: F = Words([0xffffffff00000001, 0x00000000ffffffff, 1, 0, 0, 0]);
const R2: F = Words([
    0xfffffffe00000001,
    0x0000000200000000,
    0xfffffffe00000000,
    0x0000000200000000,
    1,
    0,
]);
const B: F = Words([
    0x081188719d412dcc,
    0xf729add87a4c32ec,
    0x77f2209b1920022e,
    0xe3374bee94938ae2,
    0xb62b21f41f022094,
    0xcd08114b604fbff9,
]);
const G: Point = Point {
    x: Words([
        0x3dd0756649c0b528,
        0x20e378e2a0d6ce38,
        0x879c3afc541b4d6e,
        0x6454868459a30eff,
        0x812ff723614ede2b,
        0x4d3aadc2299e1513,
    ]),
    y: Words([
        0x23043dad4b03a4fe,
        0xa1bfa8bf7bb4a9ac,
        0x8bade7562e83b050,
        0xc6c3521968f4ffd9,
        0xdd8002263969a840,
        0x2b78abc25a15c5e9,
    ]),
    z: ONE,
};

fn mask(bit: u64) -> u64 {
    0u64.wrapping_sub(bit)
}

fn nonzero(x: u64) -> u64 {
    mask((x | x.wrapping_neg()) >> 63)
}

// Isolate the range check so scalar words do not live across inversion calls.
#[inline(never)]
fn scalar_mask(scalar: &[u8; 48]) -> u64 {
    let mut any = 0;
    let mut borrow = 0;
    for (chunk, bound) in scalar.rchunks_exact(8).zip(ORDER) {
        let word = u64::from_be_bytes(chunk.try_into().unwrap());
        any |= word;
        borrow = (word as u128).wrapping_sub(bound as u128 + borrow) >> 127;
    }
    nonzero(any) & mask(borrow as u64)
}

impl F {
    // A move can leave the original scratch slot outside Drop's volatile wipe.
    fn copy_for_return(&self) -> Self {
        Words(self.0)
    }

    fn coordinate(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; 48] = bytes.try_into().ok()?;
        let mut value = Words([0; 6]);
        for (word, chunk) in value.0.iter_mut().zip(bytes.rchunks_exact(8)) {
            *word = u64::from_be_bytes(chunk.try_into().unwrap());
        }
        if value.subtract(&P, &mut Words([0; 6])) == 0 {
            return None;
        }
        Some(value.mul(&R2))
    }

    fn write_be(&self, out: &mut [u8; 48], valid: u64) {
        let normal = self.mul(&Words([1, 0, 0, 0, 0, 0]));
        for (&word, chunk) in normal.0.iter().zip(out.rchunks_exact_mut(8)) {
            chunk.copy_from_slice(&(word & valid).to_be_bytes());
        }
    }

    #[inline(never)]
    fn nonzero(&self) -> u64 {
        nonzero(self.0.iter().fold(0, |a, b| a | b))
    }

    fn select(&mut self, other: &Self, use_other: u64) {
        for (x, y) in self.0.iter_mut().zip(&other.0) {
            *x ^= (*x ^ *y) & use_other;
        }
    }

    fn subtract(&self, rhs: &[u64; 6], out: &mut Self) -> u64 {
        let mut borrow = 0;
        for ((word, &x), &y) in out.0.iter_mut().zip(&self.0).zip(rhs) {
            let diff = (x as u128).wrapping_sub(y as u128 + borrow);
            *word = diff as u64;
            borrow = diff >> 127;
        }
        borrow as u64
    }

    // The seven-limb input is below 2p, so one masked subtraction suffices.
    fn reduce(&mut self, high: u64) {
        let mut reduced = Words([0; 6]);
        let borrow = self.subtract(&P, &mut reduced);
        self.select(&reduced, mask(high | (borrow ^ 1)));
    }

    fn add(&self, rhs: &Self) -> Self {
        let mut out = Words([0; 6]);
        let mut carry = 0;
        for ((word, &x), &y) in out.0.iter_mut().zip(&self.0).zip(&rhs.0) {
            let sum = x as u128 + y as u128 + carry;
            *word = sum as u64;
            carry = sum >> 64;
        }
        out.reduce(carry as u64);
        out.copy_for_return()
    }

    fn sub(&self, rhs: &Self) -> Self {
        let mut out = Words([0; 6]);
        let borrow = self.subtract(&rhs.0, &mut out);
        let correction = mask(borrow);
        let mut carry = 0;
        for (word, p) in out.0.iter_mut().zip(P) {
            let sum = *word as u128 + (p & correction) as u128 + carry;
            *word = sum as u64;
            carry = sum >> 64;
        }
        out.copy_for_return()
    }

    fn triple(&self) -> Self {
        self.add(self).add(self)
    }

    fn mul(&self, rhs: &Self) -> Self {
        fn accumulate(t: &mut [u64; 8], a: u64, b: &[u64; 6]) {
            let mut carry = 0;
            for (word, &limb) in t.iter_mut().zip(b) {
                let sum = a as u128 * limb as u128 + *word as u128 + carry;
                *word = sum as u64;
                carry = sum >> 64;
            }
            let top = t[6] as u128 + carry;
            t[6] = top as u64;
            t[7] += (top >> 64) as u64;
        }

        let mut t = Words([0; 8]);
        for &a in &self.0 {
            accumulate(&mut t.0, a, &rhs.0);
            // -1/p mod 2^64 = 2^32 + 1 cancels the low word.
            let m = t.0[0].wrapping_mul(0x100000001);
            accumulate(&mut t.0, m, &P);
            t.0.copy_within(1..8, 0);
            t.0[7] = 0;
        }
        let mut out = Words([0; 6]);
        out.0.copy_from_slice(&t.0[..6]);
        out.reduce(t.0[6]);
        out.copy_for_return()
    }

    fn inverse(&self) -> Self {
        let mut exponent = P;
        exponent[0] -= 2;
        let mut result = ONE;
        for word in exponent.iter().rev() {
            for shift in (0..64).rev() {
                result = result.mul(&result);
                let product = result.mul(self);
                result.select(&product, mask((word >> shift) & 1));
            }
        }
        result.copy_for_return()
    }
}

struct Point {
    x: F,
    y: F,
    z: F,
}

impl Point {
    const IDENTITY: Self = Self {
        x: Words([0; 6]),
        y: ONE,
        z: Words([0; 6]),
    };

    fn decode(peer: &[u8]) -> Option<Self> {
        if peer.len() != 97 || peer[0] != 4 {
            return None;
        }
        let x = F::coordinate(&peer[1..49])?;
        let y = F::coordinate(&peer[49..])?;
        let rhs = x.mul(&x).mul(&x).sub(&x.triple()).add(&B);
        if y.mul(&y).sub(&rhs).nonzero() != 0 {
            return None;
        }
        Some(Self { x, y, z: ONE })
    }

    // Renes-Costello-Batina, Algorithm 4 (a = -3), homogeneous (X:Y:Z).
    fn add(&self, other: &Self) -> Self {
        let xx = self.x.mul(&other.x);
        let yy = self.y.mul(&other.y);
        let zz = self.z.mul(&other.z);
        let xy = self
            .x
            .add(&self.y)
            .mul(&other.x.add(&other.y))
            .sub(&xx)
            .sub(&yy);
        let yz = self
            .y
            .add(&self.z)
            .mul(&other.y.add(&other.z))
            .sub(&yy)
            .sub(&zz);
        let xz = self
            .x
            .add(&self.z)
            .mul(&other.x.add(&other.z))
            .sub(&xx)
            .sub(&zz);
        let delta = xz.sub(&B.mul(&zz)).triple();
        let plus = yy.add(&delta);
        let minus = yy.sub(&delta);
        let term = B.mul(&xz).sub(&zz.triple()).sub(&xx).triple();
        let slope = xx.sub(&zz).triple();
        Self {
            x: xy.mul(&plus).sub(&yz.mul(&term)),
            y: plus.mul(&minus).add(&slope.mul(&term)),
            z: yz.mul(&minus).add(&xy.mul(&slope)),
        }
    }

    fn multiply(&self, scalar: &[u8; 48], x: &mut [u8; 48], y: Option<&mut [u8; 48]>) -> bool {
        let mut acc = Self::IDENTITY;
        for byte in scalar {
            for shift in (0..8).rev() {
                acc = acc.add(&acc);
                let sum = acc.add(self);
                let take = mask(((byte >> shift) & 1) as u64);
                acc.x.select(&sum.x, take);
                acc.y.select(&sum.y, take);
                acc.z.select(&sum.z, take);
            }
        }
        let valid = scalar_mask(scalar) & acc.z.nonzero();
        let inv = acc.z.inverse();
        acc.x.mul(&inv).write_be(x, valid);
        if let Some(y) = y {
            acc.y.mul(&inv).write_be(y, valid);
        }
        valid != 0
    }
}

/// Returns an uncompressed SEC1 point for a big-endian scalar in 1..n.
pub fn public_key(scalar: &[u8; 48]) -> Option<[u8; 97]> {
    let mut out = [0; 97];
    out[0] = 4;
    let (x, y) = out[1..].split_first_chunk_mut::<48>().unwrap();
    G.multiply(scalar, x, y.first_chunk_mut()).then_some(out)
}

/// Writes the fixed-width affine x-coordinate or clears the output on failure.
pub fn shared_secret(scalar: &[u8; 48], peer: &[u8], out: &mut [u8; 48]) -> bool {
    zeroize::bytes(out);
    let Some(point) = Point::decode(peer) else {
        return false;
    };
    point.multiply(scalar, out, None)
}

#[cfg(test)]
#[path = "ecdh_p384/tests.rs"]
mod tests;
