//! AES-128-GCM, written from scratch with no tables embedded as data.
//!
//! Only forward AES is needed for GCM (CTR mode and the GHASH one-time key
//! block). The S-box is generated at compile time from GF(2^8) inversion and the
//! AES affine transform. GCM uses the standard 96-bit TLS nonce form and
//! produces/verifies the full 16-byte tag. `open` verifies before decrypting.

#![allow(dead_code)]

const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut out = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            out ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    out
}

const fn gf_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    let mut result = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    while exp != 0 {
        if exp & 1 != 0 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    result
}

const fn make_sbox() -> [u8; 256] {
    let mut s = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let a = gf_inv(i as u8);
        s[i] = a ^ a.rotate_left(1) ^ a.rotate_left(2) ^ a.rotate_left(3) ^ a.rotate_left(4) ^ 0x63;
        i += 1;
    }
    s
}

const SBOX: [u8; 256] = make_sbox();
const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// Read the whole S-box with volatile loads and select by an arithmetic mask.
/// Reading every public table entry removes the secret-indexed cache lookup;
/// no branch depends on the input byte.
#[inline(never)]
fn sbox_constant_time(x: u8) -> u8 {
    let mut value = 0u8;
    let mut i = 0usize;
    while i < 256 {
        let entry = unsafe { core::ptr::read_volatile(&SBOX[i]) };
        let mask = ((((i as u8) ^ x) as u16).wrapping_sub(1) >> 8) as u8;
        value |= entry & mask;
        i += 1;
    }
    value
}

fn expand_key(key: &[u8; 16]) -> [[u8; 16]; 11] {
    let mut w = [[0u8; 4]; 44];
    for i in 0..4 {
        w[i].copy_from_slice(&key[i * 4..i * 4 + 4]);
    }
    for i in 4..44 {
        let mut temp = w[i - 1];
        if i % 4 == 0 {
            temp = [temp[1], temp[2], temp[3], temp[0]];
            for b in temp.iter_mut() {
                *b = sbox_constant_time(*b);
            }
            temp[0] ^= RCON[i / 4 - 1];
        }
        for j in 0..4 {
            w[i][j] = w[i - 4][j] ^ temp[j];
        }
    }
    let mut rk = [[0u8; 16]; 11];
    for round in 0..11 {
        for c in 0..4 {
            rk[round][c * 4..c * 4 + 4].copy_from_slice(&w[round * 4 + c]);
        }
    }
    rk
}

fn add_round_key(state: &mut [u8; 16], key: &[u8; 16]) {
    for i in 0..16 {
        state[i] ^= key[i];
    }
}

fn sub_bytes(state: &mut [u8; 16]) {
    for b in state.iter_mut() {
        *b = sbox_constant_time(*b);
    }
}

fn shift_rows(state: &mut [u8; 16]) {
    let old = *state;
    for row in 0..4 {
        for col in 0..4 {
            state[4 * col + row] = old[4 * ((col + row) % 4) + row];
        }
    }
}

fn xtime(a: u8) -> u8 {
    let mask = 0u8.wrapping_sub(a >> 7);
    (a << 1) ^ (0x1b & mask)
}

fn mix_columns(state: &mut [u8; 16]) {
    for c in 0..4 {
        let i = c * 4;
        let a0 = state[i];
        let a1 = state[i + 1];
        let a2 = state[i + 2];
        let a3 = state[i + 3];
        let t = a0 ^ a1 ^ a2 ^ a3;
        state[i] = a0 ^ t ^ xtime(a0 ^ a1);
        state[i + 1] = a1 ^ t ^ xtime(a1 ^ a2);
        state[i + 2] = a2 ^ t ^ xtime(a2 ^ a3);
        state[i + 3] = a3 ^ t ^ xtime(a3 ^ a0);
    }
}

fn aes_encrypt_block(key: &[u8; 16], block: &mut [u8; 16]) {
    let rk = expand_key(key);
    add_round_key(block, &rk[0]);
    for round_key in rk.iter().take(10).skip(1) {
        sub_bytes(block);
        shift_rows(block);
        mix_columns(block);
        add_round_key(block, round_key);
    }
    sub_bytes(block);
    shift_rows(block);
    add_round_key(block, &rk[10]);
}

fn ghash_mul(x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = y;
    for i in 0..128 {
        let bit = (x >> (127 - i)) & 1;
        z ^= v & 0u128.wrapping_sub(bit);
        let lsb = v & 1;
        v = (v >> 1) ^ (0xe100_0000_0000_0000_0000_0000_0000_0000u128 & 0u128.wrapping_sub(lsb));
    }
    z
}

fn ghash_block(y: u128, h: u128, block: [u8; 16]) -> u128 {
    let b = u128::from_be_bytes(block);
    ghash_mul(y ^ b, h)
}

fn ghash_len(y: u128, h: u128, aad_len: usize, ct_len: usize) -> u128 {
    let mut len_block = [0u8; 16];
    len_block[..8].copy_from_slice(&((aad_len as u64) * 8).to_be_bytes());
    len_block[8..].copy_from_slice(&((ct_len as u64) * 8).to_be_bytes());
    ghash_block(y, h, len_block)
}

fn ghash_data(mut y: u128, h: u128, data: &[u8]) -> u128 {
    let (chunks, rem) = data.as_chunks::<16>();
    for chunk in chunks {
        y = ghash_block(y, h, *chunk);
    }
    if !rem.is_empty() {
        let mut b = [0u8; 16];
        b[..rem.len()].copy_from_slice(rem);
        y = ghash_block(y, h, b);
    }
    y
}

fn ghash(key: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> u128 {
    let mut hb = [0u8; 16];
    aes_encrypt_block(key, &mut hb);
    let h = u128::from_be_bytes(hb);
    let y = ghash_block(0, h, [0u8; 16]);
    let y = ghash_data(y, h, aad);
    let y = ghash_data(y, h, ciphertext);
    ghash_len(y, h, aad.len(), ciphertext.len())
}

fn inc32(counter: &mut [u8; 16]) -> bool {
    let n = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]]);
    match n.checked_add(1) {
        Some(n) => {
            counter[12..].copy_from_slice(&n.to_be_bytes());
            true
        }
        None => false,
    }
}

fn ctr_blocks_fit(data_len: u64) -> bool {
    // X_0 (nonce||1) feeds the tag; plaintext blocks use counters 2..=0xffffffff.
    data_len.div_ceil(16) < u32::MAX as u64
}

fn ctr_xor(key: &[u8; 16], nonce: &[u8; 12], data: &mut [u8]) -> bool {
    if !ctr_blocks_fit(data.len() as u64) {
        return false;
    }
    let mut ctr = [0u8; 16];
    ctr[..12].copy_from_slice(nonce);
    ctr[15] = 1;
    for chunk in data.chunks_mut(16) {
        if !inc32(&mut ctr) {
            return false;
        }
        let mut ks = ctr;
        aes_encrypt_block(key, &mut ks);
        for i in 0..chunk.len() {
            chunk[i] ^= ks[i];
        }
    }
    true
}

fn tag_for(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let mut ek = j0;
    aes_encrypt_block(key, &mut ek);
    let g = ghash(key, aad, ciphertext);
    let tag_u = g ^ u128::from_be_bytes(ek);
    tag_u.to_be_bytes()
}

/// Encrypt `data` in place and return the 16-byte tag, or None if the block
/// counter would wrap (data unchanged in that case).
pub fn seal(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> Option<[u8; 16]> {
    if !ctr_xor(key, nonce, data) {
        return None;
    }
    Some(tag_for(key, nonce, aad, data))
}

/// Verify the tag, then decrypt `data` in place. On a bad tag the buffer is
/// left unchanged and false is returned. Comparison is constant-time over all
/// 16 tag bytes.
pub fn open(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], data: &mut [u8], tag: &[u8; 16]) -> bool {
    if !ctr_blocks_fit(data.len() as u64) {
        return false;
    }
    let expect = tag_for(key, nonce, aad, data);
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= expect[i] ^ tag[i];
    }
    if diff != 0 {
        return false;
    }
    ctr_xor(key, nonce, data)
}

/// AES-128-CCM (RFC 3610) with a 12-byte nonce; tag_len is 16 for
/// TLS_AES_128_CCM_SHA256 or 8 for TLS_AES_128_CCM_8_SHA256.
fn ccm_tag(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
    tag_len: usize,
) -> Option<[u8; 16]> {
    if (tag_len != 8 && tag_len != 16) || aad.len() > 0xFEFF || plaintext.len() > 0xFF_FFFF {
        return None;
    }
    let mut x = [0u8; 16];
    let mut b = [0u8; 16];
    b[0] = 0x40 | (((tag_len - 2) as u8 / 2) << 3) | 2;
    b[1..13].copy_from_slice(nonce);
    b[13] = (plaintext.len() >> 16) as u8;
    b[14] = (plaintext.len() >> 8) as u8;
    b[15] = plaintext.len() as u8;
    x.copy_from_slice(&b);
    aes_encrypt_block(key, &mut x);
    if !aad.is_empty() {
        let mut block = [0u8; 16];
        block[..2].copy_from_slice(&(aad.len() as u16).to_be_bytes());
        let first = core::cmp::min(aad.len(), 14);
        block[2..2 + first].copy_from_slice(&aad[..first]);
        for i in 0..16 { x[i] ^= block[i]; }
        aes_encrypt_block(key, &mut x);
        let mut off = first;
        while off < aad.len() {
            block = [0u8; 16];
            let take = core::cmp::min(16, aad.len() - off);
            block[..take].copy_from_slice(&aad[off..off + take]);
            for i in 0..16 { x[i] ^= block[i]; }
            aes_encrypt_block(key, &mut x);
            off += take;
        }
    }
    for chunk in plaintext.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        for i in 0..16 { x[i] ^= block[i]; }
        aes_encrypt_block(key, &mut x);
    }
    let mut s0 = [0u8; 16];
    s0[0] = 2;
    s0[1..13].copy_from_slice(nonce);
    aes_encrypt_block(key, &mut s0);
    for i in 0..16 { x[i] ^= s0[i]; }
    Some(x)
}

fn ccm_ctr(key: &[u8; 16], nonce: &[u8; 12], data: &mut [u8]) -> bool {
    if data.len() > 0xFF_FFFF { return false; }
    for (ctr, chunk) in (1u32..).zip(data.chunks_mut(16)) {
        let mut a = [0u8; 16];
        a[0] = 2;
        a[1..13].copy_from_slice(nonce);
        a[13] = (ctr >> 16) as u8;
        a[14] = (ctr >> 8) as u8;
        a[15] = ctr as u8;
        aes_encrypt_block(key, &mut a);
        for i in 0..chunk.len() { chunk[i] ^= a[i]; }
    }
    true
}

fn ccm_seal_m(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], data: &mut [u8], tag_len: usize) -> Option<[u8; 16]> {
    let tag = ccm_tag(key, nonce, aad, data, tag_len)?;
    if !ccm_ctr(key, nonce, data) { return None; }
    Some(tag)
}

fn ccm_open_m(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], data: &mut [u8], tag: &[u8], tag_len: usize) -> bool {
    if tag.len() != tag_len || data.len() > 0xFF_FFFF || !ccm_ctr(key, nonce, data) { return false; }
    let expect = match ccm_tag(key, nonce, aad, data, tag_len) {
        Some(t) => t,
        None => { ccm_ctr(key, nonce, data); return false; }
    };
    let mut diff = 0u8;
    for i in 0..tag_len { diff |= expect[i] ^ tag[i]; }
    if diff != 0 { ccm_ctr(key, nonce, data); return false; }
    true
}

pub fn ccm_seal(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> Option<[u8; 16]> {
    ccm_seal_m(key, nonce, aad, data, 16)
}

pub fn ccm_seal8(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> Option<[u8; 8]> {
    let t = ccm_seal_m(key, nonce, aad, data, 8)?;
    let mut out = [0u8; 8];
    out.copy_from_slice(&t[..8]);
    Some(out)
}

pub fn ccm_open(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], data: &mut [u8], tag: &[u8; 16]) -> bool {
    ccm_open_m(key, nonce, aad, data, tag, 16)
}

pub fn ccm_open8(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], data: &mut [u8], tag: &[u8; 8]) -> bool {
    ccm_open_m(key, nonce, aad, data, tag, 8)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hx(s: &str) -> std::vec::Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn aes128_fips197_block_vector() {
        assert_eq!(SBOX[0], 0x63);
        assert_eq!(SBOX[1], 0x7c);
        assert_eq!(SBOX[0x53], 0xed);
        let mut key = [0u8; 16];
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = i as u8;
        }
        assert_eq!(
            &expand_key(&key)[1][..],
            &hx("d6aa74fdd2af72fadaa678f1d6ab76fe")[..]
        );
        let mut block = [0u8; 16];
        for (i, byte) in block.iter_mut().enumerate() {
            *byte = (i * 0x11) as u8;
        }
        aes_encrypt_block(&key, &mut block);
        assert_eq!(&block[..], &hx("69c4e0d86a7b0430d8cdb78070b4c55a")[..]);
    }

    #[test]
    fn gcm_counter_ceiling_is_checked() {
        assert!(ctr_blocks_fit(0));
        assert!(ctr_blocks_fit(((u32::MAX as u64) - 1) * 16));
        assert!(!ctr_blocks_fit(((u32::MAX as u64) - 1) * 16 + 1));
        assert!(!ctr_blocks_fit(u64::MAX));
        let key = [0u8; 16];
        let nonce = [0u8; 12]; // CodeQL reviewed false positive: unit-test nonce for counter-ceiling arithmetic
        let mut one = [0u8; 1];
        assert!(seal(&key, &nonce, &[], &mut one).is_some());
    }

    #[test]
    fn masked_sbox_matches_the_table_for_every_byte() {
        for (i, expected) in SBOX.iter().enumerate() {
            assert_eq!(sbox_constant_time(i as u8), *expected);
        }
    }

    #[test]
    fn nist_gcm_empty_and_one_block_vectors() {
        let key = [0u8; 16];
        let nonce = [0u8; 12]; // CodeQL reviewed false positive: NIST GCM known-answer test nonce
        let mut empty = [0u8; 0];
        let tag = seal(&key, &nonce, &[], &mut empty).unwrap();
        assert_eq!(&tag, &hx("58e2fccefa7e3061367f1d57a4e7455a")[..]);

        let mut block = [0u8; 16];
        let tag = seal(&key, &nonce, &[], &mut block).unwrap();
        assert_eq!(&block[..], &hx("0388dace60b6a392f328c2b971b2fe78")[..]);
        assert_eq!(&tag, &hx("ab6e47d42cec13bdf53a67b21257bddf")[..]);
        let mut opened = block;
        assert!(open(&key, &nonce, &[], &mut opened, &tag));
        assert_eq!(opened, [0u8; 16]);
    }

    #[test]
    fn gcm_aad_and_tamper() {
        let key = [0u8; 16];
        let nonce = [0u8; 12]; // CodeQL reviewed false positive: unit-test nonce for the GCM AAD and tamper test
        let aad = b"associated data";
        let mut data = *b"secret payload";
        let tag = seal(&key, &nonce, aad, &mut data).unwrap();
        let mut bad = tag;
        bad[0] ^= 1;
        let before = data;
        assert!(!open(&key, &nonce, aad, &mut data, &bad));
        assert_eq!(data, before, "failed open must not decrypt");
        let mut wrong_aad = data;
        assert!(!open(&key, &nonce, b"wrong aad", &mut wrong_aad, &tag));
        assert!(open(&key, &nonce, aad, &mut data, &tag));
        assert_eq!(&data, b"secret payload");
    }
    #[test]
    fn ccm_reference_vector_and_tamper() {
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let nonce: [u8; 12] = core::array::from_fn(|i| (i + 16) as u8);
        let aad: [u8; 5] = core::array::from_fn(|i| (i + 0x28) as u8);
        let mut data = *b"Aurora AES-128-CCM test vector!";
        let tag = ccm_seal(&key, &nonce, &aad, &mut data).unwrap();
        assert_eq!(
            data,
            [
                0x62, 0xc0, 0xcb, 0xcf, 0x30, 0x95, 0x0d, 0xf3, 0x4f, 0xff, 0x52, 0xf1,
                0x46, 0x5c, 0xf6, 0xc5, 0x38, 0xfa, 0xf2, 0xc3, 0x50, 0x34, 0x7e, 0x0b,
                0x80, 0x8d, 0xc4, 0x24, 0xbc, 0x57, 0x4c
            ]
        );
        assert_eq!(tag, [0xbd, 0x66, 0x13, 0x7a, 0xf5, 0x2a, 0x0e, 0x9b, 0x03, 0x8e, 0xa3, 0x41, 0xf3, 0x0d, 0x71, 0x30]);
        let mut bad = tag;
        bad[0] ^= 1;
        assert!(!ccm_open(&key, &nonce, &aad, &mut data, &bad));
        assert_eq!(data, *b"\x62\xc0\xcb\xcf\x30\x95\x0d\xf3\x4f\xff\x52\xf1\x46\x5c\xf6\xc5\x38\xfa\xf2\xc3\x50\x34\x7e\x0b\x80\x8d\xc4\x24\xbc\x57\x4c");
        assert!(ccm_open(&key, &nonce, &aad, &mut data, &tag));
        assert_eq!(&data[..], b"Aurora AES-128-CCM test vector!");
    }

    #[test]
    fn ccm8_reference_vector_and_tamper() {
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let nonce: [u8; 12] = core::array::from_fn(|i| (i + 16) as u8);
        let aad: [u8; 5] = core::array::from_fn(|i| (i + 0x28) as u8);
        let mut data = *b"Aurora AES-128-CCM-8 test vector!";
        let tag = ccm_seal8(&key, &nonce, &aad, &mut data).unwrap();
        assert_eq!(tag, [0x89, 0x57, 0x84, 0x26, 0x44, 0xee, 0x5d, 0xad]);
        let mut bad = tag;
        bad[0] ^= 1;
        assert!(!ccm_open8(&key, &nonce, &aad, &mut data, &bad));
        assert!(ccm_open8(&key, &nonce, &aad, &mut data, &tag));
        assert_eq!(&data[..], b"Aurora AES-128-CCM-8 test vector!");
    }

}
