//! CPU 0 seals the worker policy before publishing a single session cohort.
//! Only static kernel callbacks cross cores. User roots and frames never do.
use super::{cpu_id, online_mask, ADMISSION};
use crate::{aspace, sched, session};
use core::sync::atomic::{AtomicPtr, Ordering};

/// Trusted callbacks run locally and cannot use CPU 0 services or shared locks.
pub struct Cohort {
    pub launch: fn(),
    pub exit: fn(u64),
    pub fault: fn(u64, u64),
}

static CURRENT: AtomicPtr<Cohort> = AtomicPtr::new(core::ptr::null_mut());

fn cohort() -> Option<&'static Cohort> {
    // Only published from a static reference. The target survives even forced teardown.
    unsafe { CURRENT.load(Ordering::Acquire).as_ref() }
}

pub fn active() -> bool {
    cohort().is_some()
}

pub(super) fn close() {
    CURRENT.store(core::ptr::null_mut(), Ordering::Release);
}

pub fn observe_exit(code: u64) {
    if let Some(c) = cohort() {
        (c.exit)(code);
    }
}

pub fn observe_fault(ec: u64, far: u64) {
    if let Some(c) = cohort() {
        (c.fault)(ec, far);
    }
}

pub(super) fn idle() -> ! {
    loop {
        if let Some(c) = cohort() {
            (c.launch)();
            break;
        }
        unsafe { core::arch::asm!("wfe", options(nostack)) };
    }
    loop {
        unsafe { core::arch::asm!("wfi", options(nostack)) };
    }
}

pub fn dispatch(c: &'static Cohort) -> bool {
    if cpu_id() != 0
        || active()
        || ADMISSION.stopping()
        || online_mask() == 1
        || sched::task_count() != 1
        || !session::is_active()
    {
        return false;
    }
    aspace::reserve_peers();
    CURRENT.store(core::ptr::from_ref(c).cast_mut(), Ordering::Release);
    unsafe { core::arch::asm!("dsb sy", "sev", options(nostack)) };
    (c.launch)();
    true
}
