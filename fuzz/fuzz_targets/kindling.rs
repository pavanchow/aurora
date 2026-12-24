#![no_main]

use libfuzzer_sys::fuzz_target;

use aurora_logic::kindling::{
    run_source_limited, COMPUTE_DEPTH_LIMIT, COMPUTE_HEAP_LIMIT, COMPUTE_OUTPUT_LIMIT,
    COMPUTE_STACK_LIMIT,
};

const MAX_INPUT_LEN: usize = 64 * 1024;
const STEP_LIMIT: u64 = 50_000;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_LEN {
        return;
    }

    // The lexer, parser, compiler and VM interpret a UTF-8 source string. Lossy
    // conversion lets arbitrary fuzzer bytes still reach the language front end;
    // the allocation is bounded by the input cap.
    let src = String::from_utf8_lossy(data);

    // Cap execution with the kernel's own memory/output limits, plus an
    // instruction budget so a loop cannot hang the fuzz worker.
    let _ = run_source_limited(
        &src,
        STEP_LIMIT,
        COMPUTE_DEPTH_LIMIT,
        COMPUTE_HEAP_LIMIT,
        COMPUTE_STACK_LIMIT,
        COMPUTE_OUTPUT_LIMIT,
    );
});
