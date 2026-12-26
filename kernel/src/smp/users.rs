//! CPU 0 publishes one cohort at a time. Only static callbacks cross cores.
use super::{cpu_id, running_mask, wait_until};
use crate::{aspace, sched, session};
use core::sync::atomic::{AtomicPtr, Ordering};

#[path = "handoff.rs"]
mod handoff;
pub use handoff::{checkpoint, relay};

#[path = "routes.rs"]
mod routes;
#[path = "team.rs"]
mod team;
#[cfg(feature = "smp-stop-test")]
pub(super) use team::arm_cancel;
pub use team::{exchange, move_task};
#[path = "work.rs"]
mod work;
#[path = "workload.rs"]
mod workload;
pub use workload::{bundle, sum};

pub struct Cohort {
    pub launch: fn(),
    pub exit: fn(u64),
    pub fault: fn(u64, u64),
}

static CURRENT: AtomicPtr<Cohort> = AtomicPtr::new(core::ptr::null_mut());
static DISPATCH: work::Dispatch = work::Dispatch::new();

fn cohort() -> Option<&'static Cohort> {
    // Only published from a static reference. The target survives even forced teardown.
    unsafe { CURRENT.load(Ordering::Acquire).as_ref() }
}

pub fn active() -> bool {
    cohort().is_some()
}

pub(super) fn close() {
    CURRENT.store(core::ptr::null_mut(), Ordering::Release);
    DISPATCH.publish(0);
    workload::forget();
    team::forget();
    handoff::forget();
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

fn participate() -> bool {
    let cpu = cpu_id();
    if !DISPATCH.claim(cpu) {
        return false;
    }
    (cohort().unwrap().launch)();
    DISPATCH.complete(cpu);
    true
}

pub(super) fn idle() -> ! {
    loop {
        if !participate() {
            unsafe { core::arch::asm!("wfe", options(nostack)) };
        }
    }
}

pub(super) fn dispatch(c: &'static Cohort) -> bool {
    dispatch_to(c, running_mask())
}

fn dispatch_to(c: &'static Cohort, mask: u32) -> bool {
    if cpu_id() != 0
        || active()
        || super::tasks::active()
        || sched::task_count() != 1
        || !session::is_active()
    {
        return false;
    }
    if mask == 0 || mask & !running_mask() != 0 || !aspace::reserve_peers(mask) {
        return false;
    }
    CURRENT.store(core::ptr::from_ref(c).cast_mut(), Ordering::Release);
    DISPATCH.publish(mask);
    unsafe { core::arch::asm!("dsb sy", "sev", options(nostack)) };
    if mask & 1 != 0 {
        assert!(participate());
    }
    // A lost peer must never authorize freeing a shared descriptor.
    assert!(wait_until(|| DISPATCH.drained(mask)));
    true
}
