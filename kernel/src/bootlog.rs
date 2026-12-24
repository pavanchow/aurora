//! Mirror the UART console into the Pi 4 reserved-memory log window.
//!
//! This is the headless evidence path for the `raspi4` board: a 1 MiB window
//! at 0x5000_0000 is reserved in the device tree (`dtoverlay=aurora-logs`) and
//! survives a warm reboot. Every byte sent through `uart::put` is copied here.
//! The window is not part of Aurora's session memory and is never wiped.


const LOG_BASE: usize = 0x5000_0000;
const LOG_SIZE: usize = 0x10_0000;
const HEADER: &[u8] = b"AURORA-BOOTLOG-v1\n";

static mut NEXT: usize = 0;
static mut DISABLED: bool = false;

/// The bootlog runs before the MMU. On real hardware, address translation off
/// means the Uart lock is the only serialization; an LL/SC `AtomicUsize`
/// fetch_add there can spin forever on Device-typed memory (QEMU TCG hides it).
#[inline]
fn next_read() -> usize {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(NEXT)) }
}
#[inline]
fn next_write(v: usize) {
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(NEXT), v) }
}
#[inline]
fn disabled_read() -> bool {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(DISABLED)) }
}
#[inline]
fn disabled_write(v: bool) {
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(DISABLED), v) }
}

/// Start a fresh log at the window's base. Done before the banner is printed.
pub fn init() {
    for i in 0..LOG_SIZE {
        unsafe { ((LOG_BASE + i) as *mut u8).write_volatile(0) };
    }
    for (i, &b) in HEADER.iter().enumerate() {
        unsafe { ((LOG_BASE + i) as *mut u8).write_volatile(b) };
    }
    next_write(HEADER.len());
    disabled_write(false);
}

/// Stop mirroring console bytes and flush what is already recorded. Called at
/// the start of the interactive shell: typed commands and vault plaintext must
/// not persist in a diagnostic window that the session wipe does not cover.
pub fn disable() {
    if !disabled_read() {
        disabled_write(true);
        flush();
    }
}

/// Append one console byte (called from `uart::put`, under the UART lock).
pub fn put(c: u8) {
    if disabled_read() {
        return;
    }
    let i = next_read();
    next_write(i.wrapping_add(1));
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
    let n = next_read().min(LOG_SIZE);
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
