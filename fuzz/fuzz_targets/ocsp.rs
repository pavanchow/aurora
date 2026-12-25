#![no_main]

use libfuzzer_sys::fuzz_target;

use aurora_logic::ocsp::{ocsp_response_from_status_request, verify_response, verify_stapled_certificate_message};
use aurora_logic::x509::{parse_certificate, DateTime};

const MAX_INPUT_LEN: usize = 64 * 1024;
const LEAF: &[u8] = include_bytes!("../../logic/testdata/ocsp-leaf.der");
const ISSUER: &[u8] = include_bytes!("../../logic/testdata/ocsp-issuer.der");

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }
    let _ = ocsp_response_from_status_request(data);
    let now = DateTime { year: 2027, month: 1, day: 15, hour: 0, min: 0, sec: 0 };
    if let (Some(leaf), Some(issuer)) = (parse_certificate(LEAF), parse_certificate(ISSUER)) {
        let _ = verify_response(data, &issuer, leaf.serial, now);
    }
    let _ = verify_stapled_certificate_message(data, now);
});
