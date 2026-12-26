//! Preemptive round-robin scheduler.
//!
//! The run-queue *policy* lives in `runqueue` (pure, unit-tested). This module
//! adds the machine state: a task control block per slot holding the task's saved
//! stack pointer, plus the actual context switch. A task's entire saved context
//! is the `TrapFrame` sitting on its own stack, so a switch is simply choosing a
//! different stack pointer to restore. The timer IRQ handler and the yield/exit
//! syscalls all funnel through `switch`.

use core::ptr;

use crate::aspace;
use crate::exceptions::{TrapFrame, TRAP_FRAME_BYTES};
use crate::runqueue::{local_slot, task_id, RunQueue, State, MAX_TASKS};
use crate::smp::{cpu_id, MAX_CPUS};
use crate::sync::SpinLock;
use crate::zeroize;

const TOTAL: usize = MAX_TASKS * MAX_CPUS;
const STACK_SIZE: usize = 64 * 1024;

#[repr(align(16))]
#[allow(dead_code)]
struct Stack([u8; STACK_SIZE]);

#[export_name = "TASK_STACKS"]
static mut STACKS: [Stack; TOTAL] = [const { Stack([0; STACK_SIZE]) }; TOTAL];

#[derive(Clone, Copy)]
struct Tcb {
    sp: usize,
    /// `aspace::MAX_ASPACES` means the kernel root; otherwise an EL0 space id.
    aspace: usize,
    /// Capability mask this task may use in addition to the session mask.
    caps: u32,
}

const KERNEL_ASPACE: usize = aspace::MAX_ASPACES;
const EMPTY_TCB: Tcb = Tcb {
    sp: 0,
    aspace: KERNEL_ASPACE,
    caps: 0,
};
/// Built-in EL0 test workloads may message and read time, but never inherit
/// session-level vault/net/compute authority.
const EL0_BASE_CAPS: u32 = (1 << 2) | (1 << 3);

struct Scheduler {
    rq: RunQueue,
    tcb: [Tcb; MAX_TASKS],
}

// Only the owner can allocate or reclaim, even between unlock and eret.
static SCHED: [SpinLock<Scheduler>; MAX_CPUS] = [const {
    SpinLock::new(Scheduler {
        rq: RunQueue::new(),
        tcb: [EMPTY_TCB; MAX_TASKS],
    })
}; MAX_CPUS];

fn local() -> &'static SpinLock<Scheduler> {
    &SCHED[cpu_id()]
}

/// SPSR for a fresh kernel task: EL1h, all interrupts unmasked (so it can be
/// preempted by the timer).
const TASK_SPSR: u64 = 0x0000_0005;

/// Prepare all idle slots on CPU 0 before any peer can race wipe reset.
pub fn init_boot_task() {
    for scheduler in &SCHED {
        let mut s = scheduler.lock();
        let id = s.rq.add().expect("task 0");
        debug_assert_eq!(id, 0);
        s.rq.set_running(id);
        s.tcb[id].caps = u32::MAX;
    }
}

/// Create a new kernel task that begins executing `entry(arg)`.
pub fn spawn(entry: extern "C" fn(usize) -> !, arg: usize) -> usize {
    crate::exceptions::without_irqs(|| {
        let mut s = local().lock();
        let id = s.rq.add().expect("out of task slots");
        clear_task_stack(id);
        let top = unsafe { (ptr::addr_of!(STACKS[task_id(cpu_id(), id)]) as usize) + STACK_SIZE };
        let sp = unsafe { build_initial_frame(top, entry as usize, arg as u64) };
        s.tcb[id].sp = sp;
        s.tcb[id].aspace = KERNEL_ASPACE;
        s.tcb[id].caps = u32::MAX;
        task_id(cpu_id(), id)
    })
}

fn clear_task_stack(id: usize) {
    unsafe {
        let base = ptr::addr_of_mut!(STACKS[task_id(cpu_id(), id)]) as *mut u8;
        zeroize::bytes(core::slice::from_raw_parts_mut(base, STACK_SIZE));
    }
}

/// Address range of the static per-task kernel stacks, for cache maintenance
/// after a wipe scrub.
pub fn task_stack_region() -> (usize, usize) {
    let base = ptr::addr_of!(STACKS) as usize;
    (base, base + TOTAL * STACK_SIZE)
}

/// Scrub every per-task kernel stack that is not the currently executing stack.
/// Called from `wipe`/`wipe_forced` without taking the scheduler lock. Returns
/// the number of bytes scrubbed. A stack containing `sp` is left alone because
/// zeroing the live frame would destroy the wipe's own caller.
pub fn scrub_task_stacks(sp: usize) -> usize {
    let mut bytes = 0usize;
    unsafe {
        let base = ptr::addr_of_mut!(STACKS) as *mut u8;
        for id in 0..TOTAL {
            let start = base.add(id * STACK_SIZE) as usize;
            let end = start + STACK_SIZE;
            if sp > start && sp <= end {
                // Scrub only the free area below the current stack pointer, with
                // the same 256-byte guard used for the main stack.
                let up = (sp.saturating_sub(256)) & !0xF;
                if up > start {
                    zeroize::bytes(core::slice::from_raw_parts_mut(
                        start as *mut u8,
                        up - start,
                    ));
                    bytes += up - start;
                }
            } else {
                zeroize::bytes(core::slice::from_raw_parts_mut(
                    start as *mut u8,
                    STACK_SIZE,
                ));
                bytes += STACK_SIZE;
            }
        }
    }
    bytes
}

/// Create a schedulable EL0 task using an already-populated address space.
/// `entry` and `stack_top` are user VAs; `arg0`/`arg1` become x0/x1.
pub fn spawn_user(
    aspace_id: usize,
    entry: usize,
    stack_top: usize,
    arg0: usize,
    arg1: usize,
    arg2: usize,
) -> Option<usize> {
    spawn_user_with_caps(aspace_id, entry, stack_top, arg0, arg1, arg2, EL0_BASE_CAPS)
}

/// Spawn an EL0 task with an explicit per-task capability mask (still bounded
/// by the active session's capability mask at each syscall).
pub fn spawn_user_with_caps(
    aspace_id: usize,
    entry: usize,
    stack_top: usize,
    arg0: usize,
    arg1: usize,
    arg2: usize,
    caps: u32,
) -> Option<usize> {
    let mut x = [0; 31];
    x[..3].copy_from_slice(&[arg0 as u64, arg1 as u64, arg2 as u64]);
    install_user(
        aspace_id,
        caps,
        TrapFrame {
            x,
            elr: entry as u64,
            spsr: 0,
            sp_el0: stack_top as u64,
            tpidr_el0: 0,
            padding: 0,
        },
    )
}

pub fn resumable(frame: &TrapFrame) -> bool {
    let pc = frame.elr as usize;
    let sp = frame.sp_el0 as usize;
    (aspace::code_va()..aspace::data_va()).contains(&pc)
        && pc & 3 == 0
        && (aspace::stack_page_va()..=aspace::stack_top_va()).contains(&sp)
        && sp & 15 == 0
}

pub fn resume_user(aspace_id: usize, mut frame: TrapFrame, caps: u32) -> Option<usize> {
    if !resumable(&frame) {
        return None;
    }
    // Reconstruct EL0t with interrupts unmasked. Only condition flags cross CPUs.
    frame.spsr &= 0xf000_0000;
    install_user(aspace_id, caps, frame)
}

pub fn install_mobile(aspace_id: usize, caps: u32, mut frame: TrapFrame) {
    assert!(aspace::mobile::slot(aspace_id).is_some());
    // Only EL0t with exceptions unmasked may resume from the user record.
    frame.spsr &= !0x3df;
    assert!(install_user(aspace_id, caps, frame).is_some());
}

fn install_user(aspace_id: usize, caps: u32, frame: TrapFrame) -> Option<usize> {
    if cpu_id() != 0 && !crate::smp::users::active() && aspace::mobile::slot(aspace_id).is_none() {
        return None;
    }
    crate::exceptions::without_irqs(|| {
        let mut s = local().lock();
        let id = s.rq.add()?;
        if !aspace::bind(aspace_id) {
            s.rq.exit(id);
            assert!(s.rq.reclaim(id));
            return None;
        }
        clear_task_stack(id);
        let top = unsafe { (ptr::addr_of!(STACKS[task_id(cpu_id(), id)]) as usize) + STACK_SIZE };
        let sp = (top - TRAP_FRAME_BYTES) & !0xF;
        unsafe { ptr::write(sp as *mut TrapFrame, frame) };
        s.tcb[id].sp = sp;
        s.tcb[id].aspace = aspace_id;
        s.tcb[id].caps = caps;
        Some(task_id(cpu_id(), id))
    })
}

unsafe fn build_initial_frame(stack_top: usize, entry: usize, arg: u64) -> usize {
    let sp = (stack_top - TRAP_FRAME_BYTES) & !0xF;
    let f = sp as *mut TrapFrame;
    ptr::write(
        f,
        TrapFrame {
            x: [0; 31],
            elr: entry as u64,
            spsr: TASK_SPSR,
            sp_el0: 0,
            tpidr_el0: 0,
            padding: 0,
        },
    );
    (*f).x[0] = arg;
    // If a task ever returns, land in the exit trampoline instead of garbage.
    (*f).x[30] = task_return as *const () as u64;
    sp
}

extern "C" fn task_return(_: usize) -> ! {
    // A returned task exits cooperatively.
    crate::syscall::sys_exit(0)
}

/// Save the outgoing stack pointer, pick the next runnable task, and return the
/// stack pointer to resume. Called from the timer IRQ (preemption) and from the
/// yield syscall (cooperation).
pub fn switch(current_sp: usize) -> usize {
    crate::sync::assert_no_spin_guard_held();
    let mut s = local().lock();
    let cur = s.rq.current();
    s.tcb[cur].sp = current_sp;
    let next = s.rq.schedule();
    install_aspace(s.tcb[cur].aspace, s.tcb[next].aspace);
    s.tcb[next].sp
}

/// Timer-driven preemption point.
pub fn on_tick(current_sp: usize) -> usize {
    crate::smp::tasks::admit();
    if let Some(i) = aspace::mobile::slot(current_aspace()) {
        return crate::smp::tasks::preempt(i, current_sp);
    }
    switch(current_sp)
}

/// Mark the current task exited and switch away. Returns the next stack pointer,
/// and the id that exited (so the caller can special-case task 0).
pub fn exit_current(current_sp: usize) -> (usize, usize) {
    crate::sync::assert_no_spin_guard_held();
    let mut s = local().lock();
    let cur = s.rq.current();
    s.tcb[cur].sp = current_sp;
    s.rq.exit(cur);
    let next = s.rq.schedule();
    install_aspace(s.tcb[cur].aspace, s.tcb[next].aspace);
    let cur_aspace = s.tcb[cur].aspace;
    if next != cur {
        let mobile = aspace::mobile::slot(cur_aspace).is_some();
        if mobile {
            aspace::mobile::unbind(cur_aspace);
        } else if cur_aspace < aspace::MAX_ASPACES {
            assert!(aspace::reclaim(cur_aspace));
        }
        if cur != 0 {
            s.rq.reclaim(cur);
            s.tcb[cur] = EMPTY_TCB;
            if !mobile && cpu_id() == 0 {
                crate::session::clear_task_mailbox(cur);
            }
        }
    }
    (s.tcb[next].sp, task_id(cpu_id(), cur))
}

/// Install the next task's root only when the privilege/address-space domain
/// actually changes. Both roots contain the kernel identity map, so code and
/// the per-task kernel stack stay reachable in either case.
fn install_aspace(from: usize, to: usize) {
    if from == to {
        return;
    }
    if to < aspace::MAX_ASPACES {
        assert!(aspace::activate(to));
    } else {
        aspace::deactivate();
    }
}

pub fn current_caps() -> u32 {
    crate::exceptions::without_irqs(|| {
        let s = local().lock();
        s.tcb[s.rq.current()].caps
    })
}

pub fn current_id() -> usize {
    crate::exceptions::without_irqs(|| task_id(cpu_id(), local().lock().rq.current()))
}

pub fn current_aspace() -> usize {
    crate::exceptions::without_irqs(|| {
        let s = local().lock();
        s.tcb[s.rq.current()].aspace
    })
}

/// Counts and state queries describe the caller's queue. Foreign IDs are invisible.
pub fn task_count() -> usize {
    crate::exceptions::without_irqs(|| local().lock().rq.task_count())
}

pub fn runnable_count() -> usize {
    crate::exceptions::without_irqs(|| local().lock().rq.runnable_count())
}

pub fn state_of(id: usize) -> State {
    local_slot(cpu_id(), id).map_or(State::Unused, |slot| local().lock().rq.state_of(slot))
}

/// Terminate a non-current task and reclaim its slot, address space, and mailbox.
/// Used as a watchdog kill for a runnable host bundle that never returns. Returns
/// false for the caller's own slot or an already-dead task.
pub fn kill_task(id: usize) -> bool {
    let Some(id) = local_slot(cpu_id(), id) else {
        return false;
    };
    crate::exceptions::without_irqs(|| {
        let mut s = local().lock();
        if id == 0
            || id == s.rq.current()
            || s.rq.state_of(id) == State::Unused
            || aspace::mobile::slot(s.tcb[id].aspace).is_some()
        {
            return false;
        }
        s.rq.exit(id);
        assert!(s.rq.reclaim(id));
        let space = s.tcb[id].aspace;
        s.tcb[id] = EMPTY_TCB;
        if space < aspace::MAX_ASPACES {
            assert!(aspace::reclaim(space));
        }
        clear_task_stack(id);
        if cpu_id() == 0 {
            crate::session::clear_task_mailbox(id);
        }
        true
    })
}

/// Reset the task table after a normal wipe. The shell/boot task is the only
/// legal caller; all boot-created tasks have exited by then. Every stale TCB,
/// run-queue state and address-space association is discarded, so a zeroed
/// TrapFrame or timed-out bundle cannot be resumed with older authority.
pub fn reset_after_wipe() {
    crate::exceptions::without_irqs(|| {
        let mut s = local().lock();
        assert_eq!(cpu_id(), 0);
        for other in &SCHED[1..] {
            // Peers cannot wake until session start publishes the new idle queues.
            let parked = unsafe { other.force_access() };
            parked.rq = RunQueue::new();
            parked.tcb = [EMPTY_TCB; MAX_TASKS];
            let idle = parked.rq.add().expect("peer idle");
            parked.rq.set_running(idle);
            parked.tcb[idle].caps = u32::MAX;
        }
        assert_eq!(s.rq.current(), 0, "normal wipe must run on the boot task");
        s.rq = RunQueue::new();
        s.tcb = [EMPTY_TCB; MAX_TASKS];
        let id = s.rq.add().expect("boot task slot after wipe");
        debug_assert_eq!(id, 0);
        s.rq.set_running(id);
        s.tcb[id].aspace = KERNEL_ASPACE;
        s.tcb[id].caps = u32::MAX;
    });
}
