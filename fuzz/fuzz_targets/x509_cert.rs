#![no_main]

use libfuzzer_sys::fuzz_target;

use aurora_logic::x509::{parse_certificate, DateTime};

const MAX_INPUT_LEN: usize = 64 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    // Exercise the date conversion the certificate parser feeds with DER-defined
    // timestamps.
    if data.len() >= 8 {
        let raw = u64::from_le_bytes(data[..8].try_into().unwrap());
        let _ = DateTime::from_unix(raw);
    }

    let Some(cert) = parse_certificate(data) else {
        return;
    };

    // The parser returns borrowed field slices lazily; drive every accessor so
    // extension, SAN, name and key decoding are all on the fuzzed path.
    let _ = cert.subject_cn();
    cert.for_each_san_dns(|_| {});
    let _ = cert.matches_ip(&[10, 0, 2, 2]);
    let _ = cert.matches_dns("example.com");
    let _ = cert.rsa_n_e();
    let _ = cert.inspect_extensions();
    if let Some(nc) = cert.name_constraints_value() {
        let _ = cert.satisfies_name_constraints(nc);
    }
    let _ = cert.satisfies_name_constraints(data);
    let _ = cert.is_ca();
    let _ = cert.ec_p256_point();
    let _ = cert.ec_p384_point();
    let _ = cert.ed25519_key();
    let _ = cert.not_before.to_unix();
    let _ = cert.not_after.to_unix();
});
