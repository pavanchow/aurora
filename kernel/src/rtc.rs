//! Polled Arm PL031 real-time clock on the QEMU `virt` board.
//!
//! This is the only wall-clock source. Certificate validation calls it once per
//! handshake; if the device is absent or returns an implausible value secure
//! HTTPS fails closed instead of silently skipping validity dates.

use core::sync::atomic::{AtomicBool, Ordering};

const RTC_BASE: usize = 0x0901_0000;
const RTC_DR: usize = 0x000;
const RTC_CR: usize = 0x00C;
const RTC_ID: usize = 0xFE0;
const RTC_ID_EXPECTED: [u8; 8] = [0x31, 0x10, 0x14, 0x00, 0x0d, 0xf0, 0x05, 0xb1];
static RTC_PRESENT: AtomicBool = AtomicBool::new(false);
static RTC_PROBED: AtomicBool = AtomicBool::new(false);

#[inline]
unsafe fn reg(off: usize) -> *mut u32 {
    (RTC_BASE + off) as *mut u32
}

fn device_id_ok() -> bool {
    unsafe {
        for (i, expected) in RTC_ID_EXPECTED.iter().enumerate() {
            let b = reg(RTC_ID + i * 4).read_volatile() as u8;
            if b != *expected {
                return false;
            }
        }
    }
    true
}

/// Probe the PL031 and enable its counter. Returns true on success. Absence is
/// not fatal to boot; it is fatal to secure certificate validation.
pub fn init() -> bool {
    // The virt PL031 window is ordinary RAM on BCM2711.
    if cfg!(feature = "raspi4") {
        return false;
    }
    if RTC_PROBED.load(Ordering::Relaxed) {
        return RTC_PRESENT.load(Ordering::Relaxed);
    }
    let ok = device_id_ok();
    if ok {
        unsafe {
            // RTCCR bit 0 enables the counter. QEMU models it as always enabled;
            // writing it is harmless and correct for real PL031 implementations.
            reg(RTC_CR).write_volatile(1);
        }
        RTC_PRESENT.store(true, Ordering::Relaxed);
    }
    RTC_PROBED.store(true, Ordering::Relaxed);
    ok
}

/// Read the current Unix seconds. Returns None when the device was not found,
/// is not enabled, or reports a time before 2000-01-01 (the common bogus reset
/// value). The PL031 counter is 32-bit and wraps in 2106; its maximum is still a
/// usable timestamp, not a reason to reject a valid current reading.
pub fn now_unix() -> Option<u64> {
    if !RTC_PRESENT.load(Ordering::Relaxed) {
        return None;
    }
    let v = unsafe { reg(RTC_DR).read_volatile() as u64 };
    if v < 946_684_800 {
        None
    } else {
        Some(v)
    }
}
