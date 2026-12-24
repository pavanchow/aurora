//! Deterministic mutation fuzzing for the X.509 parser and every accessor.
//!
//! This is the always-on smoke corpus, not a replacement for a coverage-guided
//! fuzzer: it throws truncated, bit-flipped and random DER at the parser and then
//! exercises all accessors to catch panics, panics-in-accessor and unbounded work
//! in the host test suite.

use aurora_logic::x509;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn exercise(der: &[u8]) {
    if let Some(c) = x509::parse_certificate(der) {
        let _ = c.subject_cn();
        let _ = c.matches_dns("aurora.local");
        let _ = c.matches_ip(&[10, 0, 2, 2]);
        let _ = c.rsa_n_e();
        let _ = c.ec_p256_point();
        let _ = c.ed25519_key();
        let _ = c.inspect_extensions();
        let _ = c.is_ca();
        let mut count = 0usize;
        c.for_each_san_dns(|_| count += 1);
        assert!(count < 10_000);
    }
}

#[test]
fn mutations_of_real_certificates_never_panic_or_loop() {
    let seeds: &[&[u8]] = &[
        include_bytes!("../testdata/leaf.der"),
        include_bytes!("../testdata/int.der"),
        include_bytes!("../testdata/rsaleaf.der"),
        include_bytes!("../testdata/neg_badcrit.der"),
    ];
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for seed in seeds {
        for case in 0..800 {
            let mut buf = seed.to_vec();
            match case % 4 {
                0 => {
                    let i = (rng.next() as usize) % buf.len();
                    buf[i] ^= 1u8 << (rng.next() % 8);
                }
                1 => {
                    let cut = (rng.next() as usize) % buf.len();
                    buf.truncate(cut);
                }
                2 => {
                    let i = (rng.next() as usize) % buf.len();
                    buf[i] = rng.next() as u8;
                }
                _ => {
                    let i = (rng.next() as usize) % buf.len();
                    let n = 1 + (rng.next() as usize) % core::cmp::min(8, buf.len() - i);
                    for b in &mut buf[i..i + n] {
                        *b = rng.next() as u8;
                    }
                }
            }
            exercise(&buf);
        }
    }
}

#[test]
fn random_bytes_are_rejected_or_parsed_without_panicking() {
    let mut rng = Rng(0x1234_5678_9abc_def1);
    for len in 0..512usize {
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = rng.next() as u8;
        }
        exercise(&buf);
        if len > 2 {
            buf[0] = 0x30;
            exercise(&buf);
        }
    }
}

#[test]
fn tls_certificate_list_split_is_panic_free() {
    use aurora_logic::certchain;
    let mut rng = Rng(0xdead_beef_cafe_f00d);
    for _ in 0..2000 {
        let len = (rng.next() as usize) % 1024;
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = rng.next() as u8;
        }
        let mut out: [&[u8]; certchain::MAX_CHAIN] = [&[]; certchain::MAX_CHAIN];
        let _ = certchain::split_certs(&buf, &mut out);
    }
}
