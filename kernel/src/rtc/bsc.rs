//! Exclusive BSC1 ownership on BCM2711, GPIO2/3 wired to a trusted DS3231.

use super::ds3231::{self, Controller};
use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const GPFSEL0: *mut u32 = 0xfe20_0000 as *mut u32;
const BSC1: usize = 0xfe80_4000;
static BUSY: AtomicBool = AtomicBool::new(false);
static LAST: AtomicU64 = AtomicU64::new(0);

struct Bsc1;

impl Controller for Bsc1 {
    fn read(&mut self, offset: usize) -> u32 {
        unsafe { ((BSC1 + offset) as *const u32).read_volatile() }
    }

    fn write(&mut self, offset: usize, value: u32) {
        unsafe { ((BSC1 + offset) as *mut u32).write_volatile(value) }
    }
}

pub fn init() -> bool {
    read_clock(true).is_some()
}

pub fn now_unix() -> Option<u64> {
    read_clock(false)
}

fn read_clock(probe: bool) -> Option<u64> {
    if crate::smp::cpu_id() != 0 || BUSY.swap(true, Ordering::Acquire) {
        return None;
    }
    let last = LAST.load(Ordering::Relaxed);
    let value = if last == 0 && !probe {
        None
    } else {
        unsafe {
            asm!("dsb sy", options(nostack));
            if probe {
                let old = GPFSEL0.read_volatile();
                GPFSEL0.write_volatile((old & !(0x3f << 6)) | (4 << 6) | (4 << 9));
                asm!("dsb sy", options(nostack));
            }
        }
        let fresh = ds3231::sample(&mut Bsc1, last);
        unsafe { asm!("dsb sy", options(nostack)) };
        if let Some(t) = fresh {
            LAST.store(t, Ordering::Relaxed);
        }
        fresh
    };
    BUSY.store(false, Ordering::Release);
    value
}
