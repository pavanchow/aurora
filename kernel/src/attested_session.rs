//! One synthetic token on a trusted host. No shell or network.

mod receiver;

use crate::{entropy, print, println, session, timer, uart, wipe, x25519, zeroize::Zeroizing};

fn emit(label: &str, bytes: &[u8; 32]) {
    print!("[attest] {label} ");
    for b in bytes {
        print!("{b:02x}");
    }
    println!();
}

fn exchange() -> Option<[u8; 32]> {
    session::start();
    let mut private = Zeroizing::new([0; 32]);
    if !entropy::last_key_was_hardware() || !entropy::hardware_key(&mut private) {
        return None;
    }
    let public = x25519::x25519_base(&private);
    emit("key", &public);
    let start = timer::counter();
    let budget = 45 * timer::read_cntfrq();
    receiver::receive(&private, &public, || {
        while timer::counter().wrapping_sub(start) < budget {
            if let Some(b) = uart::UART.lock().try_get() {
                return Some(b);
            }
            core::hint::spin_loop();
        }
        None
    })
}

pub fn run() -> ! {
    match exchange() {
        Some(proof) => emit("proof", &proof),
        None => println!("[attest] denied"),
    }
    wipe::handoff(wipe::Next::Shutdown)
}
