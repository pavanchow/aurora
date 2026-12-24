//! Mirror the UART console into the Pi 4 reserved-memory log window.
//!
//! This is the headless evidence path for the `raspi4` board: a 1 MiB window
//! at 0x5000_0000 is reserved in the device tree (`dtoverlay=aurora-logs`) and
//! survives a warm reboot. Every byte sent through `uart::put` is copied here.
//! The window is not part of Aurora's session memory and is never wiped.

use core::sync::atomic::{AtomicUsize, Ordering};

const LOG_BASE: usize = 0x5000_0000;
const LOG_SIZE: usize = 0x10_0000;
const HEADER: &[u8] = b"AURORA-BOOTLOG-v1\n";

static NEXT: AtomicUsize = AtomicUsize::new(0);

/// Start a fresh log at the window's base. Done before the banner is printed.
pub fn init() {
    for i in 0..LOG_SIZE {
        unsafe { ((LOG_BASE + i) as *mut u8).write_volatile(0) };
    }
    for (i, &b) in HEADER.iter().enumerate() {
        unsafe { ((LOG_BASE + i) as *mut u8).write_volatile(b) };
    }
    NEXT.store(HEADER.len(), Ordering::Relaxed);
}

/// Append one console byte (called from `uart::put`, under the UART lock).
pub fn put(c: u8) {
    let i = NEXT.fetch_add(1, Ordering::Relaxed);
    if i < LOG_SIZE {
        unsafe { ((LOG_BASE + i) as *mut u8).write_volatile(c) };
    }
    // Flush at line boundaries so a watchdog reset after a later hang does not
    // lose the evidence to dirty data-cache lines.
    if c == b'\n' {
        flush();
    }
}

/// Clean the used cache lines so a warm reset does not lose the tail of the log.
pub fn flush() {
    let n = NEXT.load(Ordering::Relaxed).min(LOG_SIZE);
    let mut p = LOG_BASE;
    let end = LOG_BASE + n;
    while p < end {
        unsafe {
            core::arch::asm!("dc civac, {}", in(reg) p, options(nostack));
        }
        p += 64;
    }
    unsafe {
        core::arch::asm!("dsb sy", options(nostack));
    }
}
