use super::{cpu_id, wait_mask, AtomicU32, Ordering};
use crate::{println, sched, syscall};

static START: AtomicU32 = AtomicU32::new(0);
static ENTERED: AtomicU32 = AtomicU32::new(0);
static PREEMPTED: AtomicU32 = AtomicU32::new(0);
static FINISHED: AtomicU32 = AtomicU32::new(0);
static DRAINED: AtomicU32 = AtomicU32::new(0);

fn mark(mask: &AtomicU32) {
    let bit = 1 << cpu_id();
    assert_eq!(mask.fetch_or(bit, Ordering::AcqRel) & bit, 0);
}

extern "C" fn worker(owner: usize) -> ! {
    assert_eq!(cpu_id(), owner);
    assert_eq!(sched::current_id(), crate::runqueue::task_id(owner, 1));
    mark(&ENTERED);
    assert!(wait_mask(&ENTERED, START.load(Ordering::Acquire)));
    // The only way back to idle before this point is a timer interrupt.
    assert!(wait_mask(&PREEMPTED, 1 << owner));
    syscall::sys_yield();
    assert_eq!(cpu_id(), owner);
    assert_eq!(sched::current_id(), crate::runqueue::task_id(owner, 1));
    mark(&FINISHED);
    syscall::sys_exit(0)
}

fn participate() {
    let bit = 1 << cpu_id();
    sched::spawn(worker, cpu_id());
    while sched::task_count() > 1 {
        if ENTERED.load(Ordering::Acquire) & bit != 0 {
            PREEMPTED.fetch_or(bit, Ordering::Release);
        }
        syscall::sys_yield();
    }
    assert_eq!(FINISHED.load(Ordering::Acquire) & bit, bit);
    mark(&DRAINED);
}

pub(super) fn idle() -> ! {
    while START.load(Ordering::Acquire) == 0 {
        if super::ADMISSION.stopping() {
            super::halt_forever();
        }
        unsafe { core::arch::asm!("wfe", options(nostack)) };
    }
    participate();
    loop {
        unsafe { core::arch::asm!("wfi", options(nostack)) };
    }
}

pub(super) fn run(mask: u32) {
    START.store(mask, Ordering::Release);
    unsafe { core::arch::asm!("dsb sy", "sev", options(nostack)) };
    participate();
    assert!(wait_mask(&DRAINED, mask));
    println!(
        "[smp] scheduler entered={:#x} preempted={:#x} finished={:#x} drained={:#x}",
        ENTERED.load(Ordering::Acquire),
        PREEMPTED.load(Ordering::Acquire),
        FINISHED.load(Ordering::Acquire),
        DRAINED.load(Ordering::Acquire)
    );
}
