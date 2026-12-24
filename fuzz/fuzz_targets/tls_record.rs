#![no_main]

use libfuzzer_sys::fuzz_target;

use aurora_logic::tls::{
    open_record, seal_record, TrafficKeys, TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256,
};

const MAX_INPUT_LEN: usize = 64 * 1024;
const MAX_PLAINTEXT_LEN: usize = 16 * 1024;
const FIXED_SECRET: [u8; 32] = [0x5a; 32];

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    // Attacker-controlled bytes through the record decryptor for both suites.
    let mut record = data.to_vec();
    let mut keys = TrafficKeys::from_secret(&FIXED_SECRET, TLS_CHACHA20_POLY1305_SHA256);
    let _ = open_record(&mut keys, &mut record);

    let mut record = data.to_vec();
    let mut keys = TrafficKeys::from_secret(&FIXED_SECRET, TLS_AES_128_GCM_SHA256);
    let _ = open_record(&mut keys, &mut record);

    // Seal a record from attacker-controlled plaintext, then open it with a
    // fresh key schedule. This reaches the post-AEAD padding and inner
    // content-type parsing, which random ciphertext cannot.
    let plaintext = &data[..data.len().min(MAX_PLAINTEXT_LEN)];
    let content_type = data.first().copied().unwrap_or(0);
    for suite in [TLS_CHACHA20_POLY1305_SHA256, TLS_AES_128_GCM_SHA256] {
        let mut out = vec![0u8; 5 + plaintext.len() + 1 + 16];
        let mut write_keys = TrafficKeys::from_secret(&FIXED_SECRET, suite);
        if let Some(n) = seal_record(&mut write_keys, content_type, plaintext, &mut out) {
            let mut read_keys = TrafficKeys::from_secret(&FIXED_SECRET, suite);
            let _ = open_record(&mut read_keys, &mut out[..n]);
        }
    }
});
