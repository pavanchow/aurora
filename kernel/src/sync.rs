//! A minimal spinlock. Aurora is single-core and takes locks only with IRQs
//! masked (inside exception handlers, or in early boot), so contention is a
//! safety net rather than a hot path.
//!
//! **Invariant: never yield, block, or context-switch while holding a
//! `SpinGuard`.** `lock()` masks IRQs and the guard restores the saved DAIF on
//! drop; if a task switched away with that guard held, the only CPU would spin
//! with IRQs masked on a lock owned by a suspended task. The scheduler's
//! `switch` and `exit_current` assert the guard count is zero before switching.

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::smp::MAX_CPUS;

pub struct SpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

static HELD_SPIN_GUARDS: [AtomicUsize; MAX_CPUS] =
    [const { AtomicUsize::new(0) }; MAX_CPUS];

#[inline]
fn guard_cpu() -> usize {
    let cpu = crate::smp::cpu_id();
    if cpu < MAX_CPUS { cpu } else { 0 }
}

/// Debug/consistency guard for the scheduler: a task must not hold a SpinGuard
/// when it is switched out. This reads one atomic; it is cheap enough to keep in
/// release builds, where a violation would be an unrecoverable single-CPU hang.
pub fn assert_no_spin_guard_held() {
    assert_eq!(
        HELD_SPIN_GUARDS[guard_cpu()].load(Ordering::Relaxed),
        0,
        "context switch while holding a SpinGuard"
    );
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
        let cpu = guard_cpu();
        HELD_SPIN_GUARDS[cpu].fetch_add(1, Ordering::Relaxed);
        SpinGuard { lock: self, daif, cpu }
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
    cpu: usize,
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
        HELD_SPIN_GUARDS[self.cpu].fetch_sub(1, Ordering::Relaxed);
        self.lock.locked.store(false, Ordering::Release);
        crate::exceptions::restore_irqs(self.daif);
    }
}
