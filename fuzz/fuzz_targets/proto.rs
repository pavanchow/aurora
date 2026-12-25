#![no_main]

use libfuzzer_sys::fuzz_target;

use aurora_logic::proto::{
    decode_chunked_in_place, http_content_length, http_header_value, is_chunked_transfer,
    parse_dns_response, parse_http_response, parse_http_url, parse_tcp, parse_udp,
    resolve_http_location, validate_http_headers, RecvBudget,
};

const MAX_INPUT_LEN: usize = 64 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    let _ = parse_udp(data);
    let _ = parse_tcp(data);

    // Exercise initial-URL host/path validation with arbitrary UTF-8 input. The
    // same bytes are also offered as URL text in case a mutation already begins
    // with a scheme; the leading bytes of the otherwise-protocol corpus stay
    // useful for the parsers above.
    if let Ok(text) = core::str::from_utf8(data) {
        let _ = parse_http_url(text);
    }

    // Use the leading bytes as the expected DNS transaction id so parsing is
    // not discarded at the id comparison.
    let want_id = if data.len() >= 2 {
        u16::from_be_bytes([data[0], data[1]])
    } else {
        0
    };
    // The answer must echo the question the client sent. Exercise both the
    // common example name and a case-folded variant; malformed inputs reach
    // the same validator.
    let _ = parse_dns_response(data, want_id, "example.com");
    let _ = parse_dns_response(data, want_id, "EXAMPLE.COM");


    if let Some((_status, body_off)) = parse_http_response(data) {
        let _ = http_header_value(data, body_off, b"content-length");
        let _ = http_header_value(data, body_off, b"location");
        let _ = http_content_length(data, body_off);
        let _ = validate_http_headers(data, body_off);
        let _ = is_chunked_transfer(data, body_off);
        if let Some(location) = http_header_value(data, body_off, b"location") {
            if let Ok(location) = core::str::from_utf8(location) {
                let _ = resolve_http_location("https://example.com/a/b?x=1", location);
            }
        }
    }

    // Fuzz the redirect resolver with both a fuzzer-controlled absolute base
    // and a fixed relative location. All held memory is bounded by the input.
    if let Ok(text) = core::str::from_utf8(data) {
        let _ = resolve_http_location("https://example.com/a/b", text);
        let _ = resolve_http_location(text, "/next");
    }

    let mut copy = data.to_vec();
    let _ = decode_chunked_in_place(&mut copy);
    if let Some((_status, body_off)) = parse_http_response(data) {
        let mut body = data[body_off..].to_vec();
        let _ = decode_chunked_in_place(&mut body);
    }

    // Total receive budget: absolute deadline plus sticky byte cap.
    if data.len() >= 16 {
        let now = u64::from_le_bytes(data[0..8].try_into().unwrap());
        let deadline = u64::from_le_bytes(data[8..16].try_into().unwrap());
        let max_bytes = usize::from(u16::from_be_bytes([data[0], data[1]]));
        let mut budget = RecvBudget::new(now, deadline, max_bytes);
        for &n in data.iter().take(256) {
            let _ = budget.charge(usize::from(n));
            let _ = budget.over_budget(now.wrapping_add(u64::from(n)));
        }
        let _ = budget.time_exceeded(deadline);
        let _ = budget.bytes_exceeded();
        let _ = budget.bytes();
    }
});
