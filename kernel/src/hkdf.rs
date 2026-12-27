use crate::sha2::{HmacSha256, SHA256_LEN as HASH_LEN};
use crate::zeroize::Zeroizing;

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
