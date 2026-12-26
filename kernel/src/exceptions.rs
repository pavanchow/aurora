//! AArch64 exception handling: the VBAR_EL1 vector table, register save/restore
//! trampolines, and the Rust-level handlers. IRQs and SVCs both save a full
//! `TrapFrame` on the current task's stack; because a task's saved context is
//! just its stack pointer to that frame, returning a *different* frame pointer
//! from a handler performs a context switch.

use core::arch::global_asm;

use crate::{aspace, gic, println, sched, syscall, timer};

/// Saved integer context, laid out to match the assembly save order.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TrapFrame {
    pub x: [u64; 31], // x0..x30
    pub elr: u64,     // return address (ELR_EL1)
    pub spsr: u64,    // saved PSTATE (SPSR_EL1)
    pub sp_el0: u64,  // user stack pointer (restored before eret)
    pub tpidr_el0: u64,
    pub padding: u64,
}

pub const TRAP_FRAME_BYTES: usize = core::mem::size_of::<TrapFrame>();

global_asm!(
    r#"
.macro SAVE_CTX
    sub     sp, sp, #288
    stp     x0, x1,   [sp, #16*0]
    stp     x2, x3,   [sp, #16*1]
    stp     x4, x5,   [sp, #16*2]
    stp     x6, x7,   [sp, #16*3]
    stp     x8, x9,   [sp, #16*4]
    stp     x10, x11, [sp, #16*5]
    stp     x12, x13, [sp, #16*6]
    stp     x14, x15, [sp, #16*7]
    stp     x16, x17, [sp, #16*8]
    stp     x18, x19, [sp, #16*9]
    stp     x20, x21, [sp, #16*10]
    stp     x22, x23, [sp, #16*11]
    stp     x24, x25, [sp, #16*12]
    stp     x26, x27, [sp, #16*13]
    stp     x28, x29, [sp, #16*14]
    mrs     x9, elr_el1
    stp     x30, x9,  [sp, #16*15]
    mrs     x10, spsr_el1
    str     x10, [sp, #16*16]
    mrs     x10, sp_el0
    str     x10, [sp, #264]
    mrs     x10, tpidr_el0
    stp     x10, xzr, [sp, #272]
.endm

.macro RESTORE_CTX
    ldr     x10, [sp, #16*16]
    msr     spsr_el1, x10
    ldr     x10, [sp, #264]
    msr     sp_el0, x10
    ldr     x10, [sp, #272]
    msr     tpidr_el0, x10
    clrex
    ldp     x30, x9, [sp, #16*15]
    msr     elr_el1, x9
    ldp     x0, x1,   [sp, #16*0]
    ldp     x2, x3,   [sp, #16*1]
    ldp     x4, x5,   [sp, #16*2]
    ldp     x6, x7,   [sp, #16*3]
    ldp     x8, x9,   [sp, #16*4]
    ldp     x10, x11, [sp, #16*5]
    ldp     x12, x13, [sp, #16*6]
    ldp     x14, x15, [sp, #16*7]
    ldp     x16, x17, [sp, #16*8]
    ldp     x18, x19, [sp, #16*9]
    ldp     x20, x21, [sp, #16*10]
    ldp     x22, x23, [sp, #16*11]
    ldp     x24, x25, [sp, #16*12]
    ldp     x26, x27, [sp, #16*13]
    ldp     x28, x29, [sp, #16*14]
    add     sp, sp, #288
.endm

// Vector table: 16 entries, each 0x80-aligned, table 0x800-aligned.
.section .text
.balign 0x800
.global vector_table
vector_table:
    .balign 0x80
    b       el1t_sync
    .balign 0x80
    b       el1t_irq
    .balign 0x80
    b       el1t_err
    .balign 0x80
    b       el1t_err

    .balign 0x80
    b       el1h_sync
    .balign 0x80
    b       el1h_irq
    .balign 0x80
    b       el1h_err
    .balign 0x80
    b       el1h_err

    .balign 0x80
    b       lower64_sync
    .balign 0x80
    b       el1h_irq
    .balign 0x80
    b       el1h_err
    .balign 0x80
    b       el1h_err

    .balign 0x80
    b       el1h_err
    .balign 0x80
    b       el1h_err
    .balign 0x80
    b       el1h_err
    .balign 0x80
    b       el1h_err

// IRQ from EL1h: save, dispatch, switch to the returned stack, restore, eret.
el1h_irq:
    SAVE_CTX
    mov     x0, sp
    bl      rust_irq_handler
    mov     sp, x0
    RESTORE_CTX
    eret

// Synchronous from EL1h: SVC syscalls and CPU faults. An SVC must save its trap
// frame on the per-task stack (the scheduler switches tasks by returning a
// different frame pointer), so its path is unchanged. A CPU fault instead
// switches SP to the dedicated exception stack BEFORE saving the frame, so a
// fault taken on an exhausted stack cannot push the 288-byte frame below the
// stack guard page into the heap. ESR is peeked with x0 stashed in tpidr_el1 so
// no syscall-argument register is disturbed on the SVC path.
el1h_sync:
    msr     tpidr_el1, x0
    mrs     x0, esr_el1
    lsr     x0, x0, #26
    cmp     x0, #0x15                // EC 0b010101 = SVC from AArch64
    b.ne    0f
    mrs     x0, tpidr_el1
    SAVE_CTX
    mov     x0, sp
    bl      rust_sync_handler
    mov     sp, x0
    RESTORE_CTX
    eret
0:
    mrs     x0, mpidr_el1
    tst     x0, #0xff
    b.ne    secondary_fatal
    ldr     x0, =__estack_top
    mov     sp, x0
    mrs     x0, tpidr_el1
    SAVE_CTX
    mov     x0, sp
    bl      rust_sync_handler
    mov     sp, x0
    RESTORE_CTX
    eret

lower64_sync:
    SAVE_CTX
    mov     x0, sp
    bl      rust_lower_sync_handler
    mov     sp, x0
    RESTORE_CTX
    eret

// The fatal fault vectors never return and never context-switch, so they always
// switch to the dedicated exception stack before saving the trap frame.
el1t_sync:
    mrs     x0, mpidr_el1
    tst     x0, #0xff
    b.ne    secondary_fatal
    ldr     x0, =__estack_top
    mov     sp, x0
    SAVE_CTX
    mov     x0, sp
    mov     x1, #0
    bl      rust_fault_handler
    b       .

el1t_irq:
    SAVE_CTX
    mov     x0, sp
    bl      rust_irq_handler
    mov     sp, x0
    RESTORE_CTX
    eret

el1t_err:
    mrs     x0, mpidr_el1
    tst     x0, #0xff
    b.ne    secondary_fatal
    ldr     x0, =__estack_top
    mov     sp, x0
    SAVE_CTX
    mov     x0, sp
    mov     x1, #1
    bl      rust_fault_handler
    b       .

el1h_err:
    mrs     x0, mpidr_el1
    tst     x0, #0xff
    b.ne    secondary_fatal
    ldr     x0, =__estack_top
    mov     sp, x0
    SAVE_CTX
    mov     x0, sp
    mov     x1, #2
    bl      rust_fault_handler
    b       .
"#
);

#[inline]
fn esr_el1() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, esr_el1", out(reg) v) };
    v
}

#[inline]
fn far_el1() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, far_el1", out(reg) v) };
    v
}

/// IRQ dispatch. Returns the stack pointer of the task to resume (which may be
/// a different task than the one interrupted, implementing preemption).
#[no_mangle]
extern "C" fn rust_irq_handler(sp: usize) -> usize {
    let iar = gic::acknowledge();
    let intid = iar & 0x3ff;

    let mut next = sp;
    let mut halt = false;
    match intid {
        timer::TIMER_INTID => {
            timer::on_tick();
            next = sched::on_tick(sp);
        }
        0..=15 => {
            halt = crate::smp::on_sgi(intid);
        }
        1023 => {} // spurious
        _ => {}
    }
    gic::end_of_interrupt(iar);
    if halt {
        crate::smp::halt_forever();
    }
    next
}

/// Synchronous exception dispatch: SVC -> syscalls, anything else -> fault.
#[no_mangle]
extern "C" fn rust_sync_handler(sp: usize) -> usize {
    let esr = esr_el1();
    let ec = esr >> 26;
    // EC 0b010101 = SVC instruction from AArch64.
    if ec == 0b010101 {
        // SVC taken from EL1: a trusted in-kernel caller, pointers not checked.
        syscall::dispatch(sp, false)
    } else {
        rust_fault_handler(sp, 3)
    }
}

/// Synchronous exceptions taken from a lower EL (EL0). An SVC is a syscall; any
/// other synchronous fault (a data or instruction abort) is an EL0 task touching
/// memory it is not allowed to. The latter is reported and recovered from rather
/// than halting the machine, so a misbehaving user task cannot take Aurora down.
#[no_mangle]
extern "C" fn rust_lower_sync_handler(sp: usize) -> usize {
    let esr = esr_el1();
    let ec = esr >> 26;
    if ec == 0b010101 {
        // SVC taken from EL0: an untrusted user task, every (ptr, len) validated.
        syscall::dispatch(sp, true)
    } else if sched::current_aspace() < aspace::MAX_ASPACES {
        // Scheduler-owned EL0 task faulted. Kill just this task and return the
        // next task's frame to the assembly restore path; the kernel survives.
        if crate::smp::users::active() || crate::smp::cpu_id() != 0 {
            crate::smp::users::observe_fault(ec, far_el1());
            return sched::exit_current(sp).0;
        }
        let far = far_el1();
        println!(
            "[isolation] EL0 task fault: ESR EC={:#04x} FAR={:#018x}; killing task",
            ec, far
        );
        let (next, id) = sched::exit_current(sp);
        println!("[isolation] EL0 task {} killed; scheduler continued", id);
        next
    } else {
        // The one-shot boot probe uses its own longjmp recovery path.
        crate::isolation::handle_el0_fault(esr, far_el1())
    }
}

#[no_mangle]
extern "C" fn rust_fault_handler(sp: usize, kind: u64) -> ! {
    // Kill switch FIRST, before any println! (UART lock) or vault/session lock:
    // scrub session RAM lock-free. A fault taken while a secret operation already
    // holds one of those locks must still wipe, and re-taking a held lock on a
    // single core would deadlock. The diagnostics below are best-effort reporting.
    let scrubbed = crate::wipe::wipe_forced();

    let esr = esr_el1();
    let far = far_el1();
    let frame = unsafe { &*(sp as *const TrapFrame) };
    let ec = esr >> 26;
    println!();
    println!("*** EXCEPTION (kind {}) ***", kind);
    println!("  ESR_EL1 = {:#018x}  (EC={:#04x})", esr, ec);
    println!("  FAR_EL1 = {:#018x}", far);
    println!("  ELR     = {:#018x}", frame.elr);
    println!("  SPSR    = {:#018x}", frame.spsr);
    println!("  {}", describe_ec(ec));

    // Prove the fault edge is closed: the trap frame was saved on the dedicated
    // exception stack, not pushed below the stack guard page into the heap. This
    // holds even when the fault is a stack overflow, because SP is switched to the
    // exception stack in the vector before the frame is saved.
    let (es, ee) = crate::mem::estack_region_range();
    let (hs, he) = crate::mem::heap_region_range();
    let on_estack = sp >= es && sp < ee;
    let in_heap = sp >= hs && sp < he;
    println!(
        "[fault] trap frame at {:#018x}: on exception stack = {}, in heap = {}",
        sp, on_estack, in_heap
    );

    // The kill-switch scrub already ran lock-free at entry; just report it.
    let remaining = crate::amnesia::fault_sentinel_count();
    println!(
        "[wipe] scrubbed {} bytes (forced, lock-free: key+vault+frames+net+heap+stack+history), caches flushed",
        scrubbed
    );
    println!(
        "[fault] post-scrub sentinel scan: secret plaintext appears {} times in session RAM",
        remaining
    );
    println!("*** halted ***");
    loop {
        unsafe { core::arch::asm!("wfe") }
    }
}

fn describe_ec(ec: u64) -> &'static str {
    match ec {
        0b000000 => "unknown reason",
        0b100000 | 0b100001 => "instruction abort",
        0b100100 | 0b100101 => "data abort",
        0b100010 => "PC alignment fault",
        0b100110 => "SP alignment fault",
        0b010101 => "SVC",
        _ => "unclassified synchronous exception",
    }
}

/// Enable IRQs (clear PSTATE.I).
#[inline]
pub fn enable_irqs() {
    unsafe { core::arch::asm!("msr daifclr, #2") }
}

/// Disable IRQs (set PSTATE.I).
#[inline]
pub fn disable_irqs() {
    unsafe { core::arch::asm!("msr daifset, #2") }
}

/// Save DAIF and mask IRQs. The returned value must be passed to
/// `restore_irqs`. Used around whole-wipe critical sections.
#[inline]
pub fn save_disable_irqs() -> u64 {
    let daif: u64;
    unsafe {
        core::arch::asm!("mrs {}, daif", out(reg) daif);
        core::arch::asm!("msr daifset, #2");
    }
    daif
}

#[inline]
pub fn restore_irqs(daif: u64) {
    unsafe { core::arch::asm!("msr daif, {}", in(reg) daif) };
}

/// Run `f` with IRQs masked, restoring the previous DAIF state afterwards. Used
/// by task-context code that takes a lock the IRQ handler also needs, so a timer
/// interrupt cannot deadlock against a lock the interrupted task is holding.
#[inline]
pub fn without_irqs<T>(f: impl FnOnce() -> T) -> T {
    let daif: u64;
    unsafe { core::arch::asm!("mrs {}, daif", out(reg) daif) };
    disable_irqs();
    let r = f();
    unsafe { core::arch::asm!("msr daif, {}", in(reg) daif) };
    r
}
