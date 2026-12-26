//! One cooperative EL0 continuation. Only CPU 0 can issue the next dispatch.
use super::{active, close, cohort, cpu_id, dispatch_to, running_mask, work, Cohort};
use crate::exceptions::{self, TrapFrame};
use crate::ptable::PAGE_SIZE;
use crate::{aspace, mem, runqueue, sched, session, syscall, zeroize};
use core::sync::atomic::{AtomicPtr, Ordering};

core::arch::global_asm!(
    r#"
.pushsection .rodata
.balign 4
.global relay_start
relay_start:
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x0, xzr
    sub sp, sp, #16
1:
    lsl x19, x19, #3
    add x19, x19, x0
    add x19, x19, #1
    mov x8, #2
    svc #0
    cmn x0, #2
    b.ne 9f
    subs x21, x21, #1
    b.eq 8f
    str x19, [x20, #4088]
    str x19, [sp]
    msr tpidr_el0, x19
    mov x8, #1
    cmp x19, x19
    svc #0
.global relay_resume
relay_resume:
    b.ne 9f
    mrs x3, tpidr_el0
    cmp x3, x19
    b.ne 9f
    ldr x3, [x20, #4088]
    cmp x3, x19
    b.ne 9f
    ldr x3, [sp]
    cmp x3, x19
    b.ne 9f
    b 1b
8:
    mov x0, x19
    mov x8, #3
    svc #0
9:
    udf #0
.global relay_end
relay_end:
.popsection
"#
);

extern "C" {
    static relay_start: u8;
    static relay_resume: u8;
    static relay_end: u8;
}

pub(super) struct Page(pub(super) usize);

impl Drop for Page {
    fn drop(&mut self) {
        unsafe {
            zeroize::bytes(core::slice::from_raw_parts_mut(
                self.0 as *mut u8,
                PAGE_SIZE,
            ))
        };
        mem::free_frame(self.0);
    }
}

struct Transfer {
    seed: u32,
    steps: usize,
    owner: usize,
    data: usize,
    stack: usize,
    saved: Option<TrapFrame>,
    result: Option<u64>,
}
const _: () = assert!(size_of::<Transfer>() <= PAGE_SIZE);

static SLOT: AtomicPtr<Transfer> = AtomicPtr::new(core::ptr::null_mut());
static RELAY: Cohort = Cohort {
    launch,
    exit: |code| with_owner(|t| t.result = Some(code)),
    fault: |_, _| {},
};

pub(super) fn forget() {
    SLOT.store(core::ptr::null_mut(), Ordering::Release);
}

// The issuer lends the frame to exactly one CPU until its idle task acknowledges retirement.
fn with_owner<R>(f: impl FnOnce(&mut Transfer) -> R) -> R {
    let ptr = SLOT.load(Ordering::Acquire);
    assert!(!ptr.is_null());
    let t = unsafe { &mut *ptr };
    assert_eq!(t.owner, cpu_id());
    f(t)
}

pub fn checkpoint(frame: &TrapFrame) -> bool {
    if !cohort().is_some_and(|c| core::ptr::eq(c, &RELAY))
        || sched::current_id() != runqueue::task_id(cpu_id(), 1)
        || sched::current_caps() != 0
        || frame.elr as usize
            != aspace::code_va()
                + (core::ptr::addr_of!(relay_resume) as usize
                    - core::ptr::addr_of!(relay_start) as usize)
        || frame.sp_el0 as usize != aspace::stack_top_va() - 16
        || !aspace::access_ok(aspace::data_va(), PAGE_SIZE, false)
        || !aspace::access_ok(aspace::stack_page_va(), PAGE_SIZE, false)
    {
        return false;
    }
    with_owner(|t| {
        unsafe {
            core::ptr::copy_nonoverlapping(
                aspace::data_va() as *const u8,
                t.data as *mut u8,
                PAGE_SIZE,
            );
            core::ptr::copy_nonoverlapping(
                aspace::stack_page_va() as *const u8,
                t.stack as *mut u8,
                PAGE_SIZE,
            );
        }
        t.saved = Some(*frame);
    });
    true
}

fn stage(t: &mut Transfer, space: usize) -> Option<usize> {
    let start = core::ptr::addr_of!(relay_start);
    let length = core::ptr::addr_of!(relay_end) as usize - start as usize;
    let code = unsafe { core::slice::from_raw_parts(start, length) };
    if !aspace::write_code_bytes(space, code) || !aspace::activate(space) {
        return None;
    }
    aspace::sync_code_icache();
    aspace::deactivate();
    if let Some(mut frame) = t.saved.take() {
        let page = |p: usize| unsafe { core::slice::from_raw_parts(p as *const u8, PAGE_SIZE) };
        if !aspace::write_data(space, page(t.data)) || !aspace::write_stack(space, page(t.stack)) {
            return None;
        }
        frame.x[0] = cpu_id() as u64;
        sched::resume_user(space, frame, 0)
    } else {
        sched::spawn_user_with_caps(
            space,
            aspace::code_va(),
            aspace::stack_top_va(),
            t.seed as usize,
            aspace::data_va(),
            t.steps,
            0,
        )
    }
}

fn launch() {
    assert_eq!(sched::task_count(), 1);
    let Some(space) = aspace::create() else {
        return;
    };
    let id = exceptions::without_irqs(|| with_owner(|t| stage(t, space)));
    let Some(id) = id else {
        assert!(aspace::destroy(space));
        return;
    };
    assert_eq!(id, runqueue::task_id(cpu_id(), 1));
    // Each hop needs one user slice unless preempted.
    for _ in 0..128 {
        if sched::task_count() == 1 {
            break;
        }
        syscall::sys_yield();
    }
    if sched::task_count() > 1 {
        sched::kill_task(id);
    }
    assert_eq!(sched::task_count(), 1);
    assert_eq!(aspace::active_range(), (0, 0));
}

pub fn relay(seed: u32) -> Option<u64> {
    let mask = running_mask();
    if cpu_id() != 0
        || active()
        || mask == 1
        || !(1..=work::MAX_N).contains(&seed)
        || !session::has_cap(session::CAP_COMPUTE)
    {
        return None;
    }
    let page = Page(mem::alloc_frame()?);
    let data = Page(mem::alloc_frame()?);
    let stack = Page(mem::alloc_frame()?);
    let ptr = page.0 as *mut Transfer;
    let steps = mask.count_ones() as usize + 1;
    unsafe {
        ptr.write(Transfer {
            seed,
            steps,
            owner: 0,
            data: data.0,
            stack: stack.0,
            saved: None,
            result: None,
        });
    }
    let mut expected = seed as u64;
    for (i, cpu) in work::relay_route(mask).enumerate() {
        unsafe { (*ptr).owner = cpu };
        SLOT.store(ptr, Ordering::Release);
        let ok = dispatch_to(&RELAY, 1 << cpu);
        close();
        if !ok {
            return None;
        }
        expected = 8 * expected + cpu as u64 + 1;
        let t = unsafe { &*ptr };
        if i + 1 == steps {
            return t.result.filter(|&code| code == expected);
        }
        if t.saved?.x[19] != expected || t.result.is_some() {
            return None;
        }
    }
    None
}
