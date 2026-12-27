use super::{
    cpu_id, online_mask,
    users::{dispatch, Cohort},
    wait_mask, ADMISSION,
};
use crate::{aspace, exceptions, println, runqueue, sched, session, syscall};
use core::sync::atomic::{AtomicU32, Ordering};

static READY: AtomicU32 = AtomicU32::new(0);
static ALLOWED: AtomicU32 = AtomicU32::new(0);
static DENIED: AtomicU32 = AtomicU32::new(0);
static FAULTED: AtomicU32 = AtomicU32::new(0);
static DRAINED: AtomicU32 = AtomicU32::new(0);
static LIVE: AtomicU32 = AtomicU32::new(0);

fn mark(mask: &AtomicU32) {
    let bit = 1 << cpu_id();
    assert_eq!(mask.fetch_or(bit, Ordering::AcqRel) & bit, 0);
}

fn exit(code: u64) {
    let cpu = cpu_id();
    let tid = sched::current_id();
    let root: u64;
    unsafe { core::arch::asm!("mrs {}, ttbr0_el1", out(reg) root, options(nostack)) }
    assert_eq!(root >> 48, (sched::current_aspace() + 1) as u64);
    if code == tid as u64 {
        if tid == runqueue::task_id(cpu, 2) {
            mark(&ALLOWED);
        } else if tid == runqueue::task_id(cpu, 3) {
            mark(&DENIED);
        }
    }
}

fn fault(ec: u64, far: u64) {
    if sched::current_id() == runqueue::task_id(cpu_id(), 4)
        && ec == 0x24
        && far == aspace::data_va() as u64 + 4096
    {
        mark(&FAULTED);
    }
}

core::arch::global_asm!(
    r#"
.pushsection .rodata
.balign 4
.global user_check
user_check:
    mov x9, x0
    ldr x10, [x9]
    cmp x10, x1
    b.ne 9f
    mrs x11, tpidr_el0
    cbnz x11, 9f
    msr tpidr_el0, x1
    str x10, [sp, #-16]!
    mov x8, #1
    svc #0
    mrs x11, tpidr_el0
    cmp x11, x1
    b.ne 9f
    ldr x11, [sp], #16
    cmp x11, x1
    b.ne 9f
    ldr x11, [x9]
    cmp x11, x1
    b.ne 9f
    mov x8, #0
    svc #0
    cmn x0, #2
    b.ne 9f
    mov x8, #2
    svc #0
    cbz x2, 8f
    cmp x0, #0
    b.le 9f
    b 7f
8:
    cmn x0, #2
    b.ne 9f
7:
    mov x0, x1
    mov x8, #3
    svc #0
9:
    udf #0
.global user_check_end
user_check_end:
.popsection
"#
);

fn launch() {
    extern "C" {
        static user_check: u8;
        static user_check_end: u8;
    }
    let check = unsafe {
        let start = core::ptr::addr_of!(user_check);
        core::slice::from_raw_parts(
            start,
            core::ptr::addr_of!(user_check_end) as usize - start as usize,
        )
    };
    let cpu = cpu_id();
    let spin = runqueue::task_id(cpu, 1);
    exceptions::without_irqs(|| {
        let foreign = if cpu == 0 { 4 } else { 0 };
        assert!(!aspace::activate(foreign) && !aspace::destroy(foreign));
        for slot in 1..=4 {
            let tid = runqueue::task_id(cpu, slot);
            let aid = aspace::create().unwrap();
            let time = slot == 2;
            let loaded = match slot {
                1 => aspace::write_code(aid, &[0x14000000]), // b .
                4 => aspace::write_code(aid, &[0xf9480000]), // ldr x0, [x0, #4096]
                _ => aspace::write_code_bytes(aid, check),
            };
            assert!(loaded && aspace::write_data(aid, &tid.to_le_bytes()));
            assert!(aspace::activate(aid));
            aspace::sync_code_icache();
            aspace::deactivate();
            let spawn = || {
                sched::spawn_user_with_caps(
                    aid,
                    aspace::code_va(),
                    aspace::stack_top_va(),
                    aspace::data_va(),
                    tid,
                    time as usize,
                    if time { session::CAP_TIME } else { 0 },
                )
            };
            assert_eq!(spawn(), Some(tid));
            assert!(spawn().is_none() && !aspace::destroy(aid) && !aspace::write_data(aid, &[0]));
        }
        assert!(aspace::create().is_none());
        mark(&READY);
    });
    assert!(wait_mask(&READY, online_mask()));
    while sched::task_count() > 2 {
        syscall::sys_yield();
    }
    // Slot 1 has no trap or yield. Idle can return from it only via the timer.
    syscall::sys_yield();
    assert_eq!(sched::state_of(spin), runqueue::State::Ready);
    mark(&DRAINED);
    if cpu == 0 {
        assert!(sched::kill_task(spin));
    } else {
        #[cfg(feature = "smp-stop-test")]
        unsafe { core::arch::asm!(".inst 0x4f00e43f", options(nostack)) };
        mark(&LIVE);
    }
}

pub fn prove() {
    let mask = online_mask();
    if mask == 1 || ADMISSION.stopping() {
        return;
    }
    assert!(dispatch(&Cohort {
        launch,
        exit,
        fault,
    }));
    for flag in [&READY, &ALLOWED, &DENIED, &FAULTED, &DRAINED] {
        assert!(wait_mask(flag, mask));
    }
    assert!(wait_mask(&LIVE, mask & !1));
    println!(
        "[smp-el0] ready={:#x} time={:#x} denied={:#x} guard={:#x} timer={:#x} live={:#x}",
        READY.load(Ordering::Acquire),
        ALLOWED.load(Ordering::Acquire),
        DENIED.load(Ordering::Acquire),
        FAULTED.load(Ordering::Acquire),
        DRAINED.load(Ordering::Acquire),
        LIVE.load(Ordering::Acquire)
    );
    #[cfg(feature = "smp-stop-test")]
    match crate::uart::getc() {
        b'T' if mask == 15 => super::users::arm_cancel(),
        b'R' if mask == 15 => super::INJECT_RESTART_FAULT.store(1, Ordering::Release),
        b'P' => {
            let _interrupted = crate::uart::UART.lock();
            panic!("cohort stop test")
        }
        b'F' => unsafe { core::arch::asm!("brk #0", options(noreturn)) },
        _ => {}
    }
}
