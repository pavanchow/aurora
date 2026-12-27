#![no_std]
#![no_main]

mod efi;
mod machine;
mod memory;
mod serial;
mod session;
mod tpm;
include!("shared.rs");

const GENERATION: u64 = if cfg!(feature = "retired") { 1 } else { 2 };

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    machine::panic()
}

extern "win64" fn native(top: usize) -> ! {
    serial::line("NATIVE");
    serial::field(
        "STACK ",
        &(top - memory::STACK_PAGES * memory::PAGE).to_be_bytes(),
    );
    serial::field("GEN ", &GENERATION.to_be_bytes());
    let success = session::run();
    machine::finish(usize::from(success))
}

extern "win64" fn complete(status: usize) -> ! {
    serial::line(match status {
        0 => "SCRUB-DENIED",
        1 => "SCRUB-OK",
        2 => "SCRUB-FAULT",
        _ => "SCRUB-PANIC",
    });
    serial::line(if tpm::shutdown() {
        "TPM-OFF"
    } else {
        "NO-SHUTDOWN"
    });
    let mut ack = [0];
    if !serial::read(&mut ack) || ack != [0x5a] {
        serial::exit(11)
    }
    serial::exit(status as u32)
}
