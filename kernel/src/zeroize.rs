//! Volatile, non-elidable clearing for secret-bearing memory.
//!
//! Plain assignments to memory that is never read again are dead stores and may
//! be removed by the optimiser. Every secret clear in the kernel goes through
//! this module so the store survives optimisation and is ordered before the
//! cache-maintenance sequence in `wipe`.

use core::ops::{Deref, DerefMut};
use core::sync::atomic::{compiler_fence, Ordering};

/// Overwrite `buf` byte by byte with volatile stores.
#[inline(never)]
pub fn bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(byte as *mut u8, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// A stack buffer cleared through `bytes` on every return path. Use this for
/// transient key material instead of plain arrays whose early `?` exits would
/// otherwise leave copies on the kernel stack for the rest of the session.
pub struct Zeroizing<T: AsMut<[u8]>> {
    value: T,
}

impl<T: AsMut<[u8]>> Zeroizing<T> {
    pub fn new(value: T) -> Self {
        Self { value }
    }
}

impl<T: AsMut<[u8]>> Deref for Zeroizing<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.value
    }
}

impl<T: AsMut<[u8]>> DerefMut for Zeroizing<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.value
    }
}

impl<T: AsMut<[u8]>> Drop for Zeroizing<T> {
    fn drop(&mut self) {
        bytes(self.value.as_mut());
    }
}
