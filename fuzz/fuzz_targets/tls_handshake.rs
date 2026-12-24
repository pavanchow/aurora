#![no_main]

use libfuzzer_sys::fuzz_target;

use aurora_logic::tls::{
    certificate_leaf, parse_certificate_verify, parse_finished, parse_server_hello,
    HandshakeBudget, HandshakeIter, ServerHandshakeOrder,
};

const MAX_INPUT_LEN: usize = 64 * 1024;
const MAX_ITERATED_MESSAGES: usize = 512;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    // Try the empty session id, and also the echo encoded in the input itself.
    // The latter lets a structurally valid ServerHello reach its extensions
    // without the harness rejecting the session-id echo first.
    let _ = parse_server_hello(data, &[]);
    if let Some(&sid_len) = data.get(38) {
        if let Some(sid) = data.get(39..39 + usize::from(sid_len)) {
            let _ = parse_server_hello(data, sid);
        }
    }

    let _ = certificate_leaf(data);
    let _ = parse_certificate_verify(data);
    let _ = parse_finished(data);

    for (msg_type, message) in HandshakeIter::new(data).take(MAX_ITERATED_MESSAGES) {
        match msg_type {
            2 => {
                let _ = parse_server_hello(message, &[]);
            }
            11 => {
                let _ = certificate_leaf(message);
            }
            15 => {
                let _ = parse_certificate_verify(message);
            }
            20 => {
                let _ = parse_finished(message);
            }
            _ => {}
        }
    }

    let mut order = ServerHandshakeOrder::new();
    for &msg_type in data {
        let _ = order.on_message(msg_type);
    }

    // Bounded record-count and byte-budget state machine.
    let mut budget = HandshakeBudget::with_limits(64, 16 * 1024);
    for &n in data {
        if !budget.charge(usize::from(n) + 1) {
            break;
        }
    }
});
