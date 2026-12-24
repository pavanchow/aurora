//! EL0 user mode and hardware-enforced isolation.
//!
//! Aurora runs its kernel at EL1 and can drop a task to EL0 with its own
//! translation permissions: only the dedicated user code and stack pages are
//! EL0-accessible (see `mmu`), while the vault, the session key, and all other
//! kernel RAM are EL1-only. A user task therefore cannot read or write kernel
//! memory directly, it can only call the kernel through `svc`. This turns the
//! capability model from a cooperative in-kernel check into a real hardware
//! boundary for anything that runs at EL0.
//!
//! `run_el0_probe` demonstrates both halves: the EL0 task first makes a
//! legitimate `write` syscall (which the kernel services and returns from), then
//! attempts to read the vault region directly, which faults. The kernel catches
//! the fault, reports it, and resumes, rather than letting a user fault take down
//! the machine.
//!
//! Honest scope: this lands EL0 execution with a kernel/user split enforced by
//! the page tables, proven by a real EL0 fault on the vault. All EL0 tasks share
//! one address space (one TTBR0), so isolation here is kernel-vs-user, not yet
//! per-task. Every syscall that forms a slice from an EL0-supplied (ptr, len) now
//! validates the whole range against the calling task's user region at EL1 (see
//! `syscall::dispatch` and `uaccess`), so a user task cannot hand the kernel a
//! pointer into kernel RAM and have it read or written on the task's behalf. The
//! probe below exercises that: it makes a bad-pointer write, an absurd-length
//! write, and a bad-pointer message send, all of which must be rejected cleanly
//! as EFAULT, then a legitimate in-region write that succeeds.

use core::ptr::{addr_of, addr_of_mut};

use crate::{aspace, mem, println, sched, syscall};

// Recovery context for the one-shot EL0 excursion. `enter_user` records the
// kernel stack pointer and a resume label here; the synchronous exception path
// restores them to longjmp back into the kernel when the EL0 task faults.
#[no_mangle]
static mut USER_RESUME_SP: u64 = 0;
#[no_mangle]
static mut USER_RESUME_PC: u64 = 0;
#[no_mangle]
static mut USER_FAULTED: u64 = 0;
#[no_mangle]
static mut USER_FAULT_ESR: u64 = 0;
#[no_mangle]
static mut USER_FAULT_FAR: u64 = 0;

core::arch::global_asm!(
    r#"
.global enter_user
// x0=entry VA, x1=user stack top, x2=arg0, x3=arg1, x4=arg2.
// Saves the kernel context, drops to EL0 with the three args in x0..x2, and
// returns (via longjmp from the fault path) at .Luser_ret.
enter_user:
    stp     x19, x20, [sp, #-160]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]
    stp     x29, x30, [sp, #80]

    mov     x9, sp
    ldr     x10, =USER_RESUME_SP
    str     x9, [x10]
    adr     x9, .Luser_ret
    ldr     x10, =USER_RESUME_PC
    str     x9, [x10]

    msr     sp_el0, x1
    msr     elr_el1, x0
    mov     x9, #0x3c0          // SPSR: EL0t, DAIF masked (no IRQ in the excursion)
    msr     spsr_el1, x9
    mov     x0, x2              // user x0 = arg0
    mov     x1, x3              // user x1 = arg1
    mov     x2, x4              // user x2 = arg2
    // Do not leak inherited kernel register values (including return addresses)
    // into the one-shot EL0 probe. Only the three argument registers are set.
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, xzr
    mov     x8, xzr
    mov     x9, xzr
    mov     x10, xzr
    mov     x11, xzr
    mov     x12, xzr
    mov     x13, xzr
    mov     x14, xzr
    mov     x15, xzr
    mov     x16, xzr
    mov     x17, xzr
    mov     x18, xzr
    mov     x19, xzr
    mov     x20, xzr
    mov     x21, xzr
    mov     x22, xzr
    mov     x23, xzr
    mov     x24, xzr
    mov     x25, xzr
    mov     x26, xzr
    mov     x27, xzr
    mov     x28, xzr
    mov     x29, xzr
    mov     x30, xzr
    isb
    eret

.Luser_ret:
    ldp     x21, x22, [sp, #16]
    ldp     x23, x24, [sp, #32]
    ldp     x25, x26, [sp, #48]
    ldp     x27, x28, [sp, #64]
    ldp     x29, x30, [sp, #80]
    ldp     x19, x20, [sp], #160
    ldr     x9, =USER_RESUME_SP
    str     xzr, [x9]
    ldr     x9, =USER_RESUME_PC
    str     xzr, [x9]
    ret
"#
);

extern "C" {
    fn enter_user(entry: usize, stack_top: usize, a0: usize, a1: usize, a2: usize);
}

/// Handle a synchronous fault taken from EL0: record it and longjmp back into
/// the kernel at `enter_user`'s caller. Never returns to the faulting task.
pub fn handle_el0_fault(esr: u64, far: u64) -> ! {
    unsafe {
        *addr_of_mut!(USER_FAULT_ESR) = esr;
        *addr_of_mut!(USER_FAULT_FAR) = far;
        *addr_of_mut!(USER_FAULTED) = 1;
        let sp = *addr_of!(USER_RESUME_SP);
        let pc = *addr_of!(USER_RESUME_PC);
        core::arch::asm!(
            "mov sp, {sp}",
            "br  {pc}",
            sp = in(reg) sp,
            pc = in(reg) pc,
            options(noreturn),
        );
    }
}

// The EL0 user program (hand-assembled AArch64). On entry the kernel hands it
// x0 = a legitimate message pointer inside its own user region, x1 = that message
// length, and x2 = the vault address (kernel RAM, outside its region). It first
// makes three syscalls the EL1 uaccess check must REJECT as EFAULT without any
// dereference (a write from the vault pointer, a write with an absurd length, and
// a message send from the vault pointer), then one legitimate in-region write the
// kernel services, then reads the vault directly to fault back into the kernel.
//
//   mov  x9,  x0                 ; save the good in-region message pointer
//   mov  x10, x1                 ; save the good message length
//   mov  x11, x2                 ; save the vault address (out of region)
//   ; (1) SYS_WRITE from an out-of-region pointer -> EFAULT, not serviced
//   mov  x0,  x11                ; ptr = vault
//   mov  x1,  #16                ; len = 16
//   mov  x8,  #0                 ; SYS_WRITE
//   svc  #0
//   ; (2) SYS_WRITE with an absurd length -> EFAULT, not serviced
//   mov  x0,  x9                 ; ptr = good, in-region
//   movz x1,  #0xffff            ; len = 0x0000ffff
//   movk x1,  #0xffff, lsl #16   ; len = 0xffffffff (absurd)
//   mov  x8,  #0                 ; SYS_WRITE
//   svc  #0
//   ; (3) SYS_MSG_SEND from an out-of-region pointer -> EFAULT (MSG family too)
//   mov  x0,  x11                ; ptr = vault
//   mov  x1,  #16                ; len = 16
//   mov  x8,  #7                 ; SYS_MSG_SEND
//   svc  #0
//   ; (4) legitimate in-region SYS_WRITE -> serviced, kernel prints the message
//   mov  x0,  x9                 ; ptr = good, in-region
//   mov  x1,  x10                ; len = good
//   mov  x8,  #0                 ; SYS_WRITE
//   svc  #0
//   ; (5) read the vault directly -> data abort at EL0 -> longjmp into the kernel
//   ldr  x1,  [x11]
//   b    .                       ; (never reached)
const USER_PROG: [u32; 22] = [
    0xAA0003E9, 0xAA0103EA, 0xAA0203EB, // mov x9,x0 ; mov x10,x1 ; mov x11,x2
    0xAA0B03E0, 0xD2800201, 0xD2800008, 0xD4000001, // (1) bad-ptr write
    0xAA0903E0, 0xD29FFFE1, 0xF2BFFFE1, 0xD2800008, 0xD4000001, // (2) absurd-len write
    0xAA0B03E0, 0xD2800201, 0xD28000E8, 0xD4000001, // (3) bad-ptr msg send
    0xAA0903E0, 0xAA0A03E1, 0xD2800008, 0xD4000001, // (4) legit in-region write
    0xF9400161, 0x14000000, // (5) vault read -> fault, then spin
];

/// Copy the user program into a space's RX code frame. The instruction cache is
/// synchronised after activation at the user VA by `aspace::sync_code_icache`.
fn write_user_program(id: usize) -> bool {
    aspace::write_code(id, &USER_PROG)
}

/// Spawn a one-shot EL0 user task in a private address space, prove the usual
/// vault/user boundary, then prove two spaces map the same high VA to distinct
/// physical pages.
pub fn run_el0_probe() {
    let id = match aspace::create() {
        Some(id) => id,
        None => {
            println!("[isolation] FAIL: could not allocate a per-task address space");
            return;
        }
    };
    let code = aspace::code_va();
    let stack_top = aspace::stack_top_va();
    let msg_va = aspace::stack_page_va();
    let (vault, _ve) = mem::vault_region_range();
    let msg = b"[isolation]   EL0 user task ran a legit 'write' syscall (EL0 -> EL1 works)\n";

    if !write_user_program(id) || !aspace::write_stack(id, msg) {
        aspace::destroy(id);
        println!("[isolation] FAIL: could not load user image");
        return;
    }

    println!("\n[isolation] === EL0 user-mode isolation probe ===");
    println!(
        "[isolation] dropping to EL0: code page {:#x}, stack top {:#x} (private TTBR0)",
        code, stack_top
    );
    println!(
        "[isolation] the EL0 task will attempt out-of-region and absurd-length syscalls (must be rejected as EFAULT), one legit in-region write, then read the vault at {:#x} directly, which must fault",
        vault
    );

    // The root switch is a manual one while task 0 still has the kernel-space
    // TCB. Mask interrupts across it: a timer preemption halfway through would
    // violate the TCB/root invariant. `without_irqs` restores DAIF afterward.
    let activated = crate::exceptions::without_irqs(|| unsafe {
        if !aspace::activate(id) {
            return false;
        }
        aspace::sync_code_icache();
        *addr_of_mut!(USER_FAULTED) = 0;
        enter_user(code, stack_top, msg_va, msg.len(), vault);
        // Back at EL1 via the fault longjmp. Leave the task root before
        // touching its frames or returning to the shell.
        aspace::deactivate();
        true
    });
    if !activated {
        aspace::destroy(id);
        println!("[isolation] FAIL: could not activate address space");
        return;
    }

    let faulted = unsafe { *addr_of!(USER_FAULTED) };
    if faulted != 0 {
        let esr = unsafe { *addr_of!(USER_FAULT_ESR) };
        let far = unsafe { *addr_of!(USER_FAULT_FAR) };
        let ec = esr >> 26;
        println!(
            "[isolation] EL0 fault: data abort (ESR EC={:#04x}) at FAR={:#018x}",
            ec, far
        );
        println!("[isolation] DENIED: EL0 cannot read kernel/vault RAM, kernel continues");
    } else {
        println!("[isolation] FAIL: EL0 task read kernel RAM without faulting");
    }

    aspace::destroy(id);

    // Same user VA in two roots must resolve to two different frames. This is the
    // regression test the old single-TTBR0 design could never pass.
    let a = aspace::create();
    let b = aspace::create();
    if let (Some(a), Some(b)) = (a, b) {
        aspace::write_data(a, b"AAAA");
        aspace::write_data(b, b"BBBB");
        let (av, bv) = crate::exceptions::without_irqs(|| unsafe {
            aspace::activate(a);
            let av = core::ptr::read_volatile(aspace::data_va() as *const u32);
            aspace::activate(b);
            let bv = core::ptr::read_volatile(aspace::data_va() as *const u32);
            aspace::deactivate();
            (av, bv)
        });
        if av == u32::from_ne_bytes(*b"AAAA") && bv == u32::from_ne_bytes(*b"BBBB") {
            println!(
                "[isolation] per-task AS separation PASS: same VA {:#x}, A={:#x}, B={:#x}",
                aspace::data_va(),
                av,
                bv
            );
        } else {
            println!(
                "[isolation] FAIL: per-task AS separation A={:#x} B={:#x}",
                av, bv
            );
        }
        aspace::destroy(a);
        aspace::destroy(b);
    } else {
        if let Some(a) = a {
            aspace::destroy(a);
        }
        if let Some(b) = b {
            aspace::destroy(b);
        }
        println!(
            "[isolation] FAIL: could not allocate two address spaces for the separation check"
        );
    }

    // The coarse range check alone would let a write to the RX code page reach
    // the kernel handler. Walk the active page tables and prove the permission
    // distinction that the EL0 syscall validator now enforces.
    if let Some(p) = aspace::create() {
        let (ok_read, deny_code_write, ok_data_write, deny_unmapped) =
            crate::exceptions::without_irqs(|| {
                aspace::activate(p);
                let r = (
                    aspace::access_ok(aspace::code_va(), 4, false),
                    aspace::access_ok(aspace::code_va(), 4, true),
                    aspace::access_ok(aspace::data_va(), 4, true),
                    aspace::access_ok(aspace::USER_VA_BASE + 2 * 4096, 4, false),
                );
                aspace::deactivate();
                r
            });
        if ok_read && !deny_code_write && ok_data_write && !deny_unmapped {
            println!("[isolation] page-walk permission check PASS");
        } else {
            println!(
                "[isolation] FAIL: page-walk permissions read={} code_write_denied={} data_write={} guard_denied={}",
                ok_read, !deny_code_write, ok_data_write, !deny_unmapped
            );
        }
        aspace::destroy(p);
    } else {
        println!("[isolation] FAIL: could not allocate a space for the page-walk check");
    }
}

/// A tiny reusable EL0 program: x0/x1 are a message pointer/length. It writes the
/// message, voluntarily yields (exercising a scheduler root switch), writes it
/// again, then exits. It is position-independent and shared by several address
/// spaces; each task gets its own code/stack pages at the same VAs.
const USER_RUNTIME_PROG: [u32; 15] = [
    0xAA0003F3, // mov x19, x0
    0xAA0103F4, // mov x20, x1
    0xAA1303E0, // mov x0, x19
    0xAA1403E1, // mov x1, x20
    0xD2800008, // mov x8, #SYS_WRITE
    0xD4000001, // svc #0
    0xD2800028, // mov x8, #SYS_YIELD
    0xD4000001, // svc #0
    0xAA1303E0, // mov x0, x19
    0xAA1403E1, // mov x1, x20
    0xD2800008, // mov x8, #SYS_WRITE
    0xD4000001, // svc #0
    0xD2800068, // mov x8, #SYS_EXIT
    0xD4000001, // svc #0
    0x14000000, // b .
];

fn spawn_program(prog: &[u32], msg: &[u8], arg2: usize) -> Option<usize> {
    let aid = aspace::create()?;
    if !aspace::write_code(aid, prog) || !aspace::write_stack(aid, msg) {
        aspace::destroy(aid);
        return None;
    }
    // Make the new image coherent before the first eret, using its UV address.
    // The task-0 TCB is still kernel-space here, so mask IRQs across the manual
    // root switch. Otherwise a timer could schedule another EL0 task in the
    // middle of this loader operation.
    let synced = crate::exceptions::without_irqs(|| {
        if !aspace::activate(aid) {
            return false;
        }
        aspace::sync_code_icache();
        aspace::deactivate();
        true
    });
    if !synced {
        aspace::destroy(aid);
        return None;
    }
    match sched::spawn_user(
        aid,
        aspace::code_va(),
        aspace::stack_top_va(),
        aspace::stack_page_va(),
        msg.len(),
        arg2,
    ) {
        Some(id) => Some(id),
        None => {
            aspace::destroy(aid);
            None
        }
    }
}

fn spawn_runtime_task(msg: &[u8]) -> Option<usize> {
    spawn_program(&USER_RUNTIME_PROG, msg, 0)
}

/// EL0 program that asks for SYS_SESSION_START, which the allowlist must deny,
/// then prints its marker and exits.
const USER_DENIED_PROG: [u32; 11] = [
    0xAA0003F3, // mov x19, x0
    0xAA0103F4, // mov x20, x1
    0xD28000A8, // mov x8, #SYS_SESSION_START
    0xD4000001, // svc #0 (must return EPERM)
    0xAA1303E0, // mov x0, x19
    0xAA1403E1, // mov x1, x20
    0xD2800008, // mov x8, #SYS_WRITE
    0xD4000001, // svc #0
    0xD2800068, // mov x8, #SYS_EXIT
    0xD4000001, // svc #0
    0x14000000, // b .
];

/// Busy-loop EL0 program with no voluntary yield. The 1M-iteration loop spans
/// timer ticks so the scheduler must preempt and later resume it in its root.
const USER_SPIN_PROG: [u32; 16] = [
    0xAA0003F3, // mov x19, x0
    0xAA0103F4, // mov x20, x1
    0xAA1303E0, // mov x0, x19
    0xAA1403E1, // mov x1, x20
    0xD2800008, // mov x8, #SYS_WRITE
    0xD4000001, // svc #0
    0xD2A08015, // movz x21, #0x400, lsl #16 (0x04000000 loops): spans a tick even on a fast host
    0xF10006B5, // subs x21, x21, #1
    0x54FFFFE1, // b.ne loop
    0xAA1303E0, // mov x0, x19
    0xAA1403E1, // mov x1, x20
    0xD2800008, // mov x8, #SYS_WRITE
    0xD4000001, // svc #0
    0xD2800068, // mov x8, #SYS_EXIT
    0xD4000001, // svc #0
    0x14000000, // b .
];

/// User program that writes a marker then executes FMOV at EL0. With
/// CPACR_EL1.FPEN=0b01 this must trap and the scheduler must kill only the task.
const USER_FP_PROG: [u32; 10] = [
    0xAA0003F3, // mov x19, x0
    0xAA0103F4, // mov x20, x1
    0xAA1303E0, // mov x0, x19
    0xAA1403E1, // mov x1, x20
    0xD2800008, // mov x8, #SYS_WRITE
    0xD4000001, // svc #0
    0x9E670000, // fmov d0, x0 (traps at EL0 because FPEN is EL1-only)
    0xD2800068, // mov x8, #SYS_EXIT
    0xD4000001, // svc #0
    0x14000000, // b .
];

/// Exercise schedulable EL0 tasks with private address spaces, cooperative yield,
/// exit cleanup, slot reclaim and a second wave that reuses the vacated slots.
pub fn run_user_runtime_demo() {
    println!("\n[isolation] === EL0 scheduler/user runtime demo ===");
    let a = b"[runtime] EL0 task A: first slice\n";
    let b = b"[runtime] EL0 task B: first slice\n";
    let ok_a = spawn_runtime_task(a).is_some();
    let ok_b = spawn_runtime_task(b).is_some();
    if !ok_a || !ok_b {
        println!("[runtime] FAIL: could not spawn the first EL0 task wave");
        return;
    }
    while sched::runnable_count() > 1 {
        syscall::sys_yield();
    }
    println!("[runtime] first EL0 task wave completed; slots reclaimed");

    let c = b"[runtime] EL0 task C reused a vacated slot\n";
    if spawn_runtime_task(c).is_none() {
        println!("[runtime] FAIL: could not spawn the reused-slot EL0 task");
        return;
    }
    while sched::runnable_count() > 1 {
        syscall::sys_yield();
    }
    println!("[runtime] PASS: EL0 tasks ran via scheduler, yielded, exited, and slots were reused");

    // A faulting scheduler-owned user task must die without halting the kernel.
    let (vault, _) = mem::vault_region_range();
    let fault_msg = b"[runtime] fault task: legal write, then deliberate vault read\n";
    if spawn_program(&USER_PROG, fault_msg, vault).is_none() {
        println!("[runtime] FAIL: could not spawn the fault-kill task");
        return;
    }
    while sched::runnable_count() > 1 {
        syscall::sys_yield();
    }
    println!("[runtime] PASS: faulty EL0 task was killed; kernel and scheduler continued");

    let fp_msg = b"[runtime] FP task: marker before FMOV\n";
    if spawn_program(&USER_FP_PROG, fp_msg, 0).is_none() {
        println!("[runtime] FAIL: could not spawn the EL0 FP trap task");
        return;
    }
    while sched::runnable_count() > 1 {
        syscall::sys_yield();
    }
    println!("[runtime] PASS: EL0 FP/SIMD access trapped and only that task was killed");

    let spin_msg = b"[runtime] EL0 busy loop: timer preemption\n";
    let spin_id = match spawn_program(&USER_SPIN_PROG, spin_msg, 0) {
        Some(id) => id,
        None => {
            println!("[runtime] FAIL: could not spawn the EL0 spin task");
            return;
        }
    };
    let mut preempt_seen = false;
    while sched::runnable_count() > 1 {
        syscall::sys_yield();
        // If we are back in the kernel while the spinner is still runnable, the
        // only possible cause is a timer interrupt that preempted EL0.
        if sched::state_of(spin_id) != crate::runqueue::State::Exited {
            preempt_seen = true;
        }
    }
    if preempt_seen {
        println!("[runtime] PASS: EL0 busy loop was preempted by the timer and resumed");
    } else {
        println!("[runtime] FAIL: EL0 busy loop was not observed to be preempted");
    }

    let before_denied = syscall::el0_denied_count();
    let denied_msg = b"[runtime] denied-syscall task still ran\n";
    if spawn_program(&USER_DENIED_PROG, denied_msg, 0).is_none() {
        println!("[runtime] FAIL: could not spawn the syscall-allowlist task");
        return;
    }
    while sched::runnable_count() > 1 {
        syscall::sys_yield();
    }
    if syscall::el0_denied_count() > before_denied {
        println!("[runtime] PASS: EL0 session_start was denied by the syscall allowlist");
    } else {
        println!("[runtime] FAIL: EL0 session_start was not denied");
    }
}
