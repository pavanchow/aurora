//! Volatile, non-elidable clearing for secret-bearing memory.
//!
//! Plain assignments to memory that is never read again are dead stores and may
//! be removed by the optimiser. Every secret clear in the kernel goes through
//! this module so the store survives optimisation and is ordered before the
//! cache-maintenance sequence in `wipe`.

use core::sync::atomic::{compiler_fence, Ordering};

/// Overwrite `buf` byte by byte with volatile stores.
#[inline(never)]
pub fn bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(byte as *mut u8, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}
