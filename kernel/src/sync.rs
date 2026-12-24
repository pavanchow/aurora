//! A minimal spinlock. Aurora is single-core and takes locks only with IRQs
//! masked (inside exception handlers, or in early boot), so contention is a
//! safety net rather than a hot path.

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

pub struct SpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for SpinLock<T> {}
unsafe impl<T: Send> Send for SpinLock<T> {}

impl<T> SpinLock<T> {
    pub const fn new(data: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(data),
        }
    }

    pub fn lock(&self) -> SpinGuard<'_, T> {
        // Single-core kernel: a lock may be taken from a task and then needed by
        // the timer IRQ or an EL0 syscall trap. Mask IRQs while the guard is held
        // and restore the previous DAIF state when it is dropped, so a timer tick
        // cannot preempt a lock holder and spin the only CPU forever on the same
        // lock. Nested guards restore back to the outer masked state.
        let daif = crate::exceptions::save_disable_irqs();
        while self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        SpinGuard { lock: self, daif }
    }

    /// Reach the data without taking the lock. Only for the forced panic/fault
    /// wipe, which must scrub even when the faulting context already holds this
    /// lock: taking it again on a single core would spin forever, so the kill
    /// switch bypasses it. Sound there because all other execution is stopped.
    ///
    /// # Safety
    /// Caller must guarantee no concurrent access (the halting fault path).
    #[allow(clippy::mut_from_ref)] // interior mutability is the point of a lock
    pub unsafe fn force_access(&self) -> &mut T {
        &mut *self.data.get()
    }
}

pub struct SpinGuard<'a, T> {
    lock: &'a SpinLock<T>,
    daif: u64,
}

impl<T> Deref for SpinGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for SpinGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for SpinGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
        crate::exceptions::restore_irqs(self.daif);
    }
}
