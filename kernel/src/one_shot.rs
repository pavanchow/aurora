//! One trusted provisioning stream, no command interpreter.
use crate::health::{Session, Stage};
use crate::{console, mem, net, println, session, syscall, timer, uart, wipe, zeroize::Zeroizing};

#[inline(never)]
fn provision() -> Option<Session> {
    let mut record = Zeroizing::new([0u8; 64]);
    if !console::receive_setup(&mut record) || &record[..4] != b"AH01" || record[5] > 1 {
        return None;
    }
    let mut job = Session::new();
    let port = u16::from_be_bytes([record[6], record[7]]);
    let allowed = record[5] == 1;
    session::start();
    if !crate::entropy::last_key_was_hardware()
        || !net::health::provision(port, &record[8..40], allowed)
    {
        return None;
    }
    let frame = mem::alloc_frame()?;
    for (i, &byte) in record[40..].iter().enumerate() {
        unsafe { core::ptr::write_volatile((frame + i) as *mut u8, byte) };
    }
    job.seal(record[4], port, allowed).then_some(job)
}

pub(crate) fn command() -> u8 {
    let start = timer::ticks();
    while timer::ticks().wrapping_sub(start) < 12000 {
        if let Some(b) = uart::UART.lock().try_get() {
            return b;
        }
        core::hint::spin_loop();
    }
    0
}

pub fn run() -> ! {
    let Some(mut job) = provision() else {
        wipe::wipe();
        println!("[health] ABORT");
        syscall::shutdown();
    };
    println!("[health] SEALED");
    if command() != b'P' {
        wipe::wipe();
        println!("[health] ABORT");
        syscall::shutdown();
    }
    let decision = job.perform(net::health::query);
    println!("[health] RESULT {}", decision.label());
    let mut next = command();
    if next == b'P' {
        println!(
            "[health] RESULT {}",
            job.perform(net::health::query).label()
        );
        next = command();
    }
    assert!(job.advance(Stage::Quiescing));
    wipe::wipe();
    if next != b'W' {
        println!("[health] ABORT");
        syscall::shutdown();
    }
    assert!(job.advance(Stage::Scrubbed));
    println!("[health] SCRUBBED");
    if command() == b'X' {
        assert!(job.advance(Stage::Terminated));
        println!("[health] TERMINATED");
    } else {
        println!("[health] ABORT");
    }
    syscall::shutdown()
}
