//! FIPS 202. Lanes are indexed by x + 5*y and bytes enter least significant first.

use crate::zeroize;
use core::mem::size_of_val;

const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];
const RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

#[derive(Default)]
struct Keccak {
    state: [u64; 25],
    mixed: [u64; 25],
    parity: [u64; 5],
}

impl Drop for Keccak {
    fn drop(&mut self) {
        for words in [&mut self.state[..], &mut self.mixed, &mut self.parity] {
            let len = size_of_val(words);
            // SAFETY: exclusively borrowed u64 words contain no padding and accept all-zero bytes.
            let bytes = unsafe { core::slice::from_raw_parts_mut(words.as_mut_ptr().cast(), len) };
            zeroize::bytes(bytes);
        }
    }
}

impl Keccak {
    fn permute(&mut self) {
        let a = &mut self.state;
        let b = &mut self.mixed;
        let c = &mut self.parity;
        for rc in RC {
            for x in 0..5 {
                c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
            }
            for x in 0..5 {
                let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
                for y in 0..5 {
                    let i = x + 5 * y;
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = (a[i] ^ d).rotate_left(RHO[i]);
                }
            }
            for y in (0..25).step_by(5) {
                for x in 0..5 {
                    a[x + y] = b[x + y] ^ (!b[(x + 1) % 5 + y] & b[(x + 2) % 5 + y]);
                }
            }
            a[0] ^= rc;
        }
    }

    fn xor_byte(&mut self, i: usize, byte: u8) {
        self.state[i / 8] ^= u64::from(byte) << (8 * (i % 8));
    }
}

fn sponge<const RATE: usize>(parts: &[&[u8]], suffix: u8, out: &mut [u8]) {
    let mut s = Keccak::default();
    let mut pos = 0;
    for part in parts {
        for &byte in *part {
            s.xor_byte(pos, byte);
            pos += 1;
            if pos == RATE {
                s.permute();
                pos = 0;
            }
        }
    }
    s.xor_byte(pos, suffix);
    s.xor_byte(RATE - 1, 0x80);
    for block in out.chunks_mut(RATE) {
        s.permute();
        for (i, byte) in block.iter_mut().enumerate() {
            *byte = (s.state[i / 8] >> (8 * (i % 8))) as u8;
        }
    }
}

pub(super) fn sha3_256(input: &[u8], out: &mut [u8; 32]) {
    sponge::<136>(&[input], 0x06, out);
}

pub(super) fn sha3_512(parts: &[&[u8]], out: &mut [u8; 64]) {
    sponge::<72>(parts, 0x06, out);
}

pub(super) fn shake128(parts: &[&[u8]], out: &mut [u8]) {
    sponge::<168>(parts, 0x1f, out);
}

pub(super) fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    sponge::<136>(parts, 0x1f, out);
}
