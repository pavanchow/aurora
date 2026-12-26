//! Panic wipe / kill switch.
//!
//! `wipe()` scrubs the session's reachable RAM in order of value: the session
//! key dies first, then the vault region, then the whole physical frame pool.
//! Every byte is overwritten with zeros through volatile writes so the compiler
//! cannot elide the scrub, and the data cache is then cleaned and invalidated so
//! no plaintext survives in a dirty cache line. The elapsed time is measured
//! with the cycle-resolution generic timer counter and reported, to show the
//! wipe is fast. It is reachable from the `wipe` shell command, the `wipe`
//! syscall, the kernel panic handler, and normal shutdown.
//!
//! Scope: this scrubs the RAM Aurora manages as session working memory (the
//! vault region, the frame pool, and the network scratch region that holds the
//! virtio rings, receive buffers, and any fetched HTTP body), the key, and the
//! free part of the kernel stack below the current stack pointer, where
//! decrypted secrets or fetched bytes that transited a now-returned frame would
//! otherwise linger. After `wipe_inner` returns, the wrapper also scrubs that
//! just-completed frame. The wrapper and its caller frames remain live and are
//! outside the returning proof. Terminal paths discard the old execution stack.
//! A physical attacker with cold-boot or DMA access is out of scope.

use core::sync::atomic::AtomicU64;
use core::sync::atomic::AtomicUsize;
use core::sync::atomic::{compiler_fence, Ordering};

use crate::{aspace, mem, net, println, sched, session, shell};

/// Incremented on every completed wipe. The shell uses this to detect that a
/// command wiped and reinitialised the heap while its command String was live.
static GENERATION: AtomicU64 = AtomicU64::new(0);
/// SP at the deepest entry to `wipe_inner`; the wrapper scrubs that now-dead
/// frame after the call returns.
static WIPE_FRAME_SP: AtomicUsize = AtomicUsize::new(0);
static WIPE_PROBE_ADDR: AtomicUsize = AtomicUsize::new(0);
static WIPE_GAP_PROBE_ADDR: AtomicUsize = AtomicUsize::new(0);
static WIPE_SAVED_DAIF: AtomicU64 = AtomicU64::new(0);

const WIPE_STACK_GUARD: usize = 256;

/// Nonreturning wipes abandon the old frames before entering Rust on this stack.
const SHELL_WIPE_STACK_SIZE: usize = 1_048_576;

extern "C" {
    static __wipe_stack_bottom: u8;
    static __wipe_stack_top: u8;
    static __wipe_guard_start: u8;
}

pub fn shell_wipe_stack_range() -> (usize, usize) {
    (
        core::ptr::addr_of!(__wipe_stack_bottom) as usize,
        core::ptr::addr_of!(__wipe_stack_top) as usize,
    )
}

pub fn shell_wipe_guard_page() -> usize {
    core::ptr::addr_of!(__wipe_guard_start) as usize
}

core::arch::global_asm!(
    r#"
.macro CLEAR_SIMD
    .inst 0x4f00e400
    .inst 0x4f00e401
    .inst 0x4f00e402
    .inst 0x4f00e403
    .inst 0x4f00e404
    .inst 0x4f00e405
    .inst 0x4f00e406
    .inst 0x4f00e407
    .inst 0x4f00e408
    .inst 0x4f00e409
    .inst 0x4f00e40a
    .inst 0x4f00e40b
    .inst 0x4f00e40c
    .inst 0x4f00e40d
    .inst 0x4f00e40e
    .inst 0x4f00e40f
    .inst 0x4f00e410
    .inst 0x4f00e411
    .inst 0x4f00e412
    .inst 0x4f00e413
    .inst 0x4f00e414
    .inst 0x4f00e415
    .inst 0x4f00e416
    .inst 0x4f00e417
    .inst 0x4f00e418
    .inst 0x4f00e419
    .inst 0x4f00e41a
    .inst 0x4f00e41b
    .inst 0x4f00e41c
    .inst 0x4f00e41d
    .inst 0x4f00e41e
    .inst 0x4f00e41f
    .inst 0xd51b441f
    .inst 0xd51b443f
.endm

.global shell_wipe_switch
shell_wipe_switch:
    // Only DAIF and the closed continuation tag cross the stack boundary.
    msr     tpidr_el0, xzr
    msr     tpidr_el1, xzr
    msr     sp_el0, xzr
    msr     far_el1, xzr
    msr     elr_el1, xzr
    msr     spsr_el1, xzr
    msr     esr_el1, xzr
    clrex
    ldr     x9, =__wipe_stack_bottom
    ldr     x10, =__wipe_stack_top
    mov     sp, x10
    mov     x11, x9
1:
    stp     xzr, xzr, [x11], #16
    cmp     x11, x10
    b.lo    1b
    mov     x2, xzr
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
    CLEAR_SIMD
    bl      shell_wipe_entry
    b       .

.macro RETIRE_STACK
    // No calls or stack-relative loads until the continuation.
    mov     sp, x10
    mov     x11, x9
2:
    stp     xzr, xzr, [x11], #16
    cmp     x11, x10
    b.lo    2b
    dsb     sy
3:
    dc      civac, x9
    add     x9, x9, #64
    cmp     x9, x10
    b.lo    3b
    dsb     sy
    isb
    msr     tpidr_el0, xzr
    msr     tpidrro_el0, xzr
    msr     tpidr_el1, xzr
    msr     sp_el0, xzr
    msr     elr_el1, xzr
    msr     spsr_el1, xzr
    msr     esr_el1, xzr
    msr     far_el1, xzr
    clrex
    .irp    reg, x2,x3,x4,x5,x6,x7,x8,x9,x10,x11,x12,x13,x14,x15,x16,x17,x18,x19,x20,x21,x22,x23,x24,x25,x26,x27,x28,x29,x30
    mov     \reg, xzr
    .endr
    CLEAR_SIMD
    msr     nzcv, xzr
.endm

.macro CONTROL
    .if {test}
    mov     x22, #0x715a
    stp     x22, x22, [sp, #-16]!
    .inst   0x4f00e43f
    .endif
.endm

.global shell_wipe_clear_regs
shell_wipe_clear_regs:
    msr     daifset, #0xf
    CONTROL
.global shell_retire_begin
shell_retire_begin:
    ldr     x9, =__wipe_stack_bottom
    ldr     x10, =__wipe_stack_top
    RETIRE_STACK
    b       shell_wipe_finish

.global retire_fatal
retire_fatal:
    msr     daifset, #0xf
    msr     cntp_ctl_el0, xzr
    CONTROL
.global fatal_retire_begin
fatal_retire_begin:
    ldr     x9, =PANIC_WIPE_STACK
    add     x10, x9, #32768
    RETIRE_STACK
    mov     x0, xzr
    mov     x1, xzr
.global fatal_retired
fatal_retired:
    wfe
    b       fatal_retired
"#,
    test = const cfg!(feature = "smp-stop-test") as usize,
);

core::arch::global_asm!(
    r#"
.global scrub_stack_range_leaf
scrub_stack_range_leaf:
    // x0 = inclusive low, x1 = exclusive high; no stack use before ret.
    cmp     x0, x1
    b.hs    2f
1:
    stp     xzr, xzr, [x0], #16
    cmp     x0, x1
    b.lo    1b
2:
    ret
"#
);

extern "C" {
    fn retire_fatal() -> !;
    fn shell_wipe_switch(daif: u64, next: Next) -> !;
    fn shell_wipe_clear_regs(daif: u64, next: Next) -> !;
    pub fn scrub_stack_range_leaf(start: usize, end: usize);
}

#[inline(always)]
pub fn current_sp() -> usize {
    sp_now()
}

#[derive(Clone, Copy)]
#[repr(u64)]
pub enum Next {
    Shell,
    NetworkProof,
    Replace,
    Shutdown,
    #[cfg(feature = "health-experiment")]
    Scrubbed,
    #[cfg(feature = "health-experiment")]
    Abort,
}

pub fn handoff(next: Next) -> ! {
    let daif = crate::exceptions::save_disable_irqs();
    unsafe { shell_wipe_switch(daif, next) }
}

#[no_mangle]
extern "C" fn shell_wipe_entry(daif: u64, next: Next) -> ! {
    match next {
        Next::Replace => {
            let r = wipe();
            println!(
                "[wipe] prior session scrubbed before restart: {} bytes in {} cycles",
                r.bytes, r.cycles
            );
        }
        #[cfg(feature = "health-experiment")]
        Next::Scrubbed | Next::Abort => {
            wipe();
        }
        Next::Shell | Next::NetworkProof | Next::Shutdown => {
            wipe_and_report();
        }
    }
    unsafe { shell_wipe_clear_regs(daif, next) }
}

#[no_mangle]
extern "C" fn shell_wipe_finish(daif: u64, next: Next) -> ! {
    crate::exceptions::restore_irqs(daif);
    match next {
        Next::Shell => println!(
            "[wipe] shell restarted on dedicated wipe stack ({} bytes)",
            SHELL_WIPE_STACK_SIZE
        ),
        Next::Replace => {
            crate::syscall::sys_session_start();
        }
        Next::NetworkProof => net::finish_netamnesia(),
        Next::Shutdown => crate::syscall::shutdown(),
        #[cfg(feature = "health-experiment")]
        Next::Scrubbed => crate::one_shot::finish(),
        #[cfg(feature = "health-experiment")]
        Next::Abort => {
            println!("[health] ABORT");
            crate::syscall::shutdown()
        }
    }
    crate::shell::run()
}

pub fn retire_after_fault() -> ! {
    unsafe { retire_fatal() }
}

/// An SVC masks IRQs. Resume the new shell with the calling EL1 mask.
pub fn replace_svc(next: Next, spsr: u64) -> ! {
    unsafe { shell_wipe_switch(spsr & 0x3c0, next) }
}

pub fn generation() -> u64 {
    GENERATION.load(Ordering::SeqCst)
}

#[inline]
fn cntpct() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, cntpct_el0", out(reg) v, options(nomem, nostack)) };
    v
}

#[inline]
fn sp_now() -> usize {
    let v: usize;
    unsafe { core::arch::asm!("mov {}, sp", out(reg) v, options(nomem, nostack)) };
    v
}

#[inline]
fn cntfrq() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) v, options(nomem, nostack)) };
    v
}

/// Overwrite `[start, end)` with zeros via volatile 8-byte writes.
fn scrub(start: usize, end: usize) {
    let mut p = start;
    while p + 8 <= end {
        unsafe { core::ptr::write_volatile(p as *mut u64, 0) };
        p += 8;
    }
    while p < end {
        unsafe { core::ptr::write_volatile(p as *mut u8, 0) };
        p += 1;
    }
    compiler_fence(Ordering::SeqCst);
}

/// Clean and invalidate the data cache over `[start, end)` so the zeros reach
/// RAM and no stale plaintext line survives. 64-byte cache lines on cortex-a72.
fn clean_invalidate(start: usize, end: usize) {
    const LINE: usize = 64;
    let mut p = start & !(LINE - 1);
    while p < end {
        unsafe { core::arch::asm!("dc civac, {}", in(reg) p, options(nostack)) };
        p += LINE;
    }
    unsafe { core::arch::asm!("dsb ish", "isb", options(nostack)) };
}

/// Drop the data-cache lines for `[start, end)` without writing them back.
/// Used only by the post-wipe cache-pressure proof after `clean_invalidate`
/// has already pushed zeros to RAM. If a range were not genuinely scrubbed,
/// this exposes the old physical bytes instead of a cached zero line.
pub fn discard_dcache_for_proof(start: usize, end: usize) {
    const LINE: usize = 64;
    let mut p = start & !(LINE - 1);
    while p < end {
        unsafe { core::arch::asm!("dc ivac, {}", in(reg) p, options(nostack)) };
        p += LINE;
    }
    unsafe { core::arch::asm!("dsb ish", "isb", options(nostack)) };
}

pub struct WipeReport {
    pub bytes: usize,
    pub cycles: u64,
    pub freq_hz: u64,
}

impl WipeReport {
    pub fn micros(&self) -> u64 {
        self.cycles
            .saturating_mul(1_000_000)
            .checked_div(self.freq_hz)
            .unwrap_or(0)
    }
}

/// Scrub all reachable session RAM. Key first, then vault, then frame pool.
#[inline(never)]
fn wipe_inner() -> WipeReport {
    WIPE_FRAME_SP.store(sp_now(), Ordering::SeqCst);
    let start = cntpct();
    WIPE_SAVED_DAIF.store(
        crate::exceptions::save_disable_irqs(),
        Ordering::SeqCst,
    );

    crate::smp::stop_others();

    // A boot-only marker lives in this function's own frame. The wrapper below
    // finds it after return, then proves that the returned frame scrub removed it.
    let mut wipe_frame_probe = [0u8; 32];
    WIPE_PROBE_ADDR.store(wipe_frame_probe.as_mut_ptr() as usize, Ordering::SeqCst);
    {
        const PROBE: &[u8] = b"AURORA_WIPE_FRAME_PROBE_7f3a9c";
        let mut i = 0;
        while i < PROBE.len() {
            unsafe {
                core::ptr::write_volatile(wipe_frame_probe.as_mut_ptr().add(i), PROBE[i]);
            }
            i += 1;
        }
    }

    // 1. Key material dies first.
    let key_bytes = session::zero_key_first();

    // The task's user root may be active if a kernel path initiates a wipe
    // while a user space exists. Return to the kernel root before the frame
    // pool (and any user code/data) is scrubbed.
    aspace::deactivate();

    // 2. Vault region.
    let (vs, ve) = mem::vault_region_range();
    scrub(vs, ve);

    // 3. Entire physical frame pool.
    let (fs, fe) = mem::frame_pool_range();
    scrub(fs, fe);

    // 3b. The network scratch region: virtio rings, receive buffers, and the
    // fetched HTTP body, so no byte pulled off the network survives a wipe. The
    // NIC is marked down first so a later network use re-initializes cleanly
    // instead of trusting the now-zeroed rings.
    let net_stopped = net::on_wipe();
    let (ns, ne) = mem::netbuf_region_range();
    if net_stopped {
        scrub(ns, ne);
    }

    let console_stopped = crate::console::on_wipe();
    let (cs, ce) = crate::console::scratch_range();
    if console_stopped {
        scrub(cs, ce);
    }

    // 4. The free part of the kernel stack, below the current stack pointer.
    // Decrypted vault plaintext and other secrets that transited a now-returned
    // stack frame live here; the live frames above SP (this wipe's own frames)
    // are left untouched. Leave a small guard below SP so the scrub loop's own
    // stack use is never overwritten mid-flight. The wrapper scrubs
    // [se, caller SP) after return, closing this guard band plus the wipe frame.
    let (sb, st) = mem::stack_region_range();
    let (ws, wt) = shell_wipe_stack_range();
    let sp = sp_now();
    // Scrub the free part below the current live stack. The other two stacks are
    // inactive and are scrubbed in full. After a shell wipe moves the shell to
    // the dedicated stack, a later returning selftest wipe can run
    // there, so the dedicated stack must get the same below-SP treatment.
    let on_main = sp > sb && sp <= st;
    let on_wipe = sp > ws && sp <= wt;
    let main_end = if on_main {
        (sp.saturating_sub(WIPE_STACK_GUARD)) & !0xF
    } else {
        st
    };
    let wipe_end = if on_wipe {
        (sp.saturating_sub(WIPE_STACK_GUARD)) & !0xF
    } else {
        wt
    };
    let stack_bytes = main_end.saturating_sub(sb);
    if stack_bytes > 0 {
        scrub(sb, main_end);
    }
    let wipe_stack_bytes = wipe_end.saturating_sub(ws);
    if wipe_stack_bytes > 0 {
        scrub(ws, wipe_end);
    }
    // Per-task kernel stacks hold saved EL0 trap frames and syscall frames.
    let task_stack_bytes = sched::scrub_task_stacks(sp);
    let (ts, te) = sched::task_stack_region();
    let (ss, smp_end) = crate::smp::stack_region();
    scrub(ss, smp_end);
    clean_invalidate(ss, smp_end);
    // The exception stack holds a trap frame after a fatal fault. Scrub all of
    // it when the wipe is not executing from that stack; from the stack itself,
    // use the same below-SP policy as the main stack.
    let (es, ee) = mem::estack_region_range();
    let ee = if sp > es && sp <= ee {
        (sp.saturating_sub(WIPE_STACK_GUARD)) & !0xF
    } else {
        ee
    };
    let estack_bytes = ee.saturating_sub(es);
    if estack_bytes > 0 {
        scrub(es, ee);
    }

    // 4b. The shell's command history is static, not heap. Scrub it explicitly;
    // otherwise a typed secret (`vault put api-key ...`) remains after the wipe.
    shell::scrub_history();
    crate::bundle::on_wipe();

    // 4c. The whole heap. This is the region the normal path used to omit.
    // Every owner of a heap allocation must be dead or forgotten before this
    // point; the shell detects the generation change and forgets its command
    // String. Rebuild the allocator below so the shell can continue cleanly.
    let (hs, he) = mem::heap_region_range();
    scrub(hs, he);

    // 5. Push the zeros past the cache into RAM.
    clean_invalidate(vs, ve);
    clean_invalidate(fs, fe);
    if net_stopped {
        clean_invalidate(ns, ne);
    }
    clean_invalidate(hs, he);
    if stack_bytes > 0 {
        clean_invalidate(sb, main_end);
    }
    if wipe_stack_bytes > 0 {
        clean_invalidate(ws, wipe_end);
    }
    if task_stack_bytes > 0 {
        clean_invalidate(ts, te);
    }
    if estack_bytes > 0 {
        clean_invalidate(es, ee);
    }

    // 6. Forget session metadata and all task/address-space bookkeeping.
    // The normal wipe is only issued from the boot task; reset to it so a stale
    // TCB or zeroed TrapFrame from a killed bundle cannot become runnable.
    session::teardown();
    sched::reset_after_wipe();
    aspace::reset_after_wipe();
    mem::reinit_frames();
    mem::reinit_heap();
    crate::mmu::invalidate_icache_all();
    // The vault key, session metadata and shell history live in .bss, outside
    // the heap/frame/vault ranges. They were zeroed with volatile stores; clean
    // those cache lines as well so the old bytes cannot remain in RAM.
    let (bs, be) = mem::bss_region_range();
    #[cfg(feature = "raspi4-rng200")]
    crate::rng200::on_wipe();
    clean_invalidate(bs, be);
    if !net_stopped || !console_stopped {
        // Never return a wipe report or recycle memory still owned by a device.
        crate::syscall::shutdown();
    }
    GENERATION.fetch_add(1, Ordering::SeqCst);

    let cycles = cntpct().wrapping_sub(start);
    let _ = unsafe { core::ptr::read_volatile(wipe_frame_probe.as_ptr().add(31)) };
    let bytes = key_bytes
        + (ve - vs)
        + (fe - fs)
        + (ne - ns)
        + (he - hs)
        + stack_bytes
        + wipe_stack_bytes
        + (smp_end - ss)
        + task_stack_bytes
        + estack_bytes;
    let report = WipeReport {
        bytes,
        cycles,
        freq_hz: cntfrq(),
    };
    seed_wipe_gap_probe();
    report
}

/// Unconditional, lock-free wipe for the panic/fault path. Scrubs the key and
/// every physical session range WITHOUT taking the VAULT/UART/SESSION/net locks
/// and without printing or allocating, so a fault taken mid-secret-operation
/// (while one of those locks is held) still scrubs instead of deadlocking on a
/// spinlock a single core would re-enter. This is the security-defining path and
/// must never block. Returns bytes scrubbed.
///
/// Unlike `wipe()` it also scrubs the whole in-use heap (where TLS/net/`format!`
/// allocations land) and intentionally destroys the allocator's own free-list
/// nodes living there: the machine halts after a forced wipe, except in the
/// amnesia gate, which rebuilds the heap afterward.
#[no_mangle]
pub extern "C" fn wipe_forced() -> usize {
    let saved_irqs = crate::exceptions::save_disable_irqs();
    crate::smp::stop_others();
    // 1. Key material dies first, without taking the VAULT lock.
    let key_bytes = unsafe { session::zero_key_forced() };
    // Lock-free but mandatory: never scrub frame-backed user memory while an
    // EL0 page-table root is active. This only switches TTBR0 and clears a
    // static active-id word; it takes no lock.
    aspace::deactivate();
    aspace::forget_roots();
    // The session mailbox/broker/net-grant statics are not part of any region
    // scrub and the fault may have interrupted code holding SESSION.lock().
    unsafe { session::wipe_state_forced() };

    // 2. Vault region, frame pool, network scratch. `on_wipe` is lock-free and
    //    resets the virtio device before its rings/buffers are scrubbed.
    let (vs, ve) = mem::vault_region_range();
    scrub(vs, ve);
    let (fs, fe) = mem::frame_pool_range();
    scrub(fs, fe);
    let net_stopped = net::on_wipe();
    let (ns, ne) = mem::netbuf_region_range();
    if net_stopped {
        scrub(ns, ne);
    }
    let console_stopped = crate::console::on_wipe();
    let (cs, ce) = crate::console::scratch_range();
    if console_stopped {
        scrub(cs, ce);
    }
    // The static shell history is secret-bearing too. This path cannot take the
    // history lock (the fault may have interrupted it), so bypass it.
    unsafe { shell::scrub_history_forced() };
    crate::bundle::on_wipe();

    // 3. The entire in-use heap.
    let (hs, he) = mem::heap_region_range();
    scrub(hs, he);

    // 4. The free part of both kernel stacks below SP (same policy as wipe()).
    let (sb, st) = mem::stack_region_range();
    let (ws, wt) = shell_wipe_stack_range();
    let sp = sp_now();
    let se = if sp > sb && sp <= st {
        (sp.saturating_sub(256)) & !0xF
    } else {
        st
    };
    let we = if sp > ws && sp <= wt {
        (sp.saturating_sub(256)) & !0xF
    } else {
        wt
    };
    let stack_bytes = se.saturating_sub(sb);
    if stack_bytes > 0 {
        scrub(sb, se);
    }
    let wipe_stack_bytes = we.saturating_sub(ws);
    if wipe_stack_bytes > 0 {
        scrub(ws, we);
    }
    let task_stack_bytes = sched::scrub_task_stacks(sp);
    let (ts, te) = sched::task_stack_region();
    let (ss, smp_end) = crate::smp::stack_region();
    scrub(ss, smp_end);
    clean_invalidate(ss, smp_end);
    let (es, ee) = mem::estack_region_range();
    let ee = if sp > es && sp <= ee {
        (sp.saturating_sub(256)) & !0xF
    } else {
        ee
    };
    let estack_bytes = ee.saturating_sub(es);
    if estack_bytes > 0 {
        scrub(es, ee);
    }

    clean_invalidate(vs, ve);
    clean_invalidate(fs, fe);
    if net_stopped {
        clean_invalidate(ns, ne);
    }
    clean_invalidate(hs, he);
    if stack_bytes > 0 {
        clean_invalidate(sb, se);
    }
    if wipe_stack_bytes > 0 {
        clean_invalidate(ws, we);
    }
    if task_stack_bytes > 0 {
        clean_invalidate(ts, te);
    }
    if estack_bytes > 0 {
        clean_invalidate(es, ee);
    }

    crate::mmu::invalidate_icache_all();
    let (bs, be) = mem::bss_region_range();
    #[cfg(feature = "raspi4-rng200")]
    crate::rng200::on_wipe();
    clean_invalidate(bs, be);
    if !net_stopped || !console_stopped {
        // Never return a wipe report or recycle memory still owned by a device.
        crate::syscall::shutdown();
    }
    GENERATION.fetch_add(1, Ordering::SeqCst);
    let bytes = key_bytes
        + (ve - vs)
        + (fe - fs)
        + (ne - ns)
        + (he - hs)
        + stack_bytes
        + wipe_stack_bytes
        + (smp_end - ss)
        + task_stack_bytes
        + estack_bytes;
    crate::exceptions::restore_irqs(saved_irqs);
    bytes
}

/// A boot-only probe planted by a short-lived call late in wipe_inner. Its frame
/// lives in the former 256-byte guard band below the wipe frame; the wrapper
/// must find it before its extended scrub and not after.
#[inline(never)]
fn seed_wipe_gap_probe() {
    let mut probe = [0u8; 32];
    WIPE_GAP_PROBE_ADDR.store(probe.as_mut_ptr() as usize, Ordering::SeqCst);
    const PROBE: &[u8] = b"AURORA_WIPE_GAP_PROBE_7f3a9d";
    let mut i = 0;
    while i < PROBE.len() {
        unsafe {
            core::ptr::write_volatile(probe.as_mut_ptr().add(i), PROBE[i]);
        }
        i += 1;
    }
    let _ = unsafe { core::ptr::read_volatile(probe.as_ptr().add(31)) };
}

#[cfg(feature = "test-anchors")]
fn probe_count(start: usize, end: usize, needle: &[u8]) -> usize {
    let mut count = 0usize;
    if needle.is_empty() || end <= start || end - start < needle.len() {
        return 0;
    }
    let last = end - needle.len();
    let mut p = start;
    while p <= last {
        let mut ok = true;
        for (i, &b) in needle.iter().enumerate() {
            if unsafe { core::ptr::read_volatile((p + i) as *const u8) } != b {
                ok = false;
                break;
            }
        }
        if ok {
            count += 1;
        }
        p += 1;
    }
    count
}

/// Run the wipe, then scrub the now-dead frame of `wipe_inner` (the frame that
/// executed the wipe is above SP during the call and was therefore untouched).
/// Callers still need their own live frames to return to the shell.
#[inline(never)]
pub fn wipe() -> WipeReport {
    let start = cntpct();
    let mut r = wipe_inner();
    let from = WIPE_FRAME_SP.load(Ordering::SeqCst);
    let to = sp_now();
    let (sb, st) = mem::stack_region_range();
    let (es, ee) = mem::estack_region_range();
    let (ws, wt) = shell_wipe_stack_range();
    let in_main = from >= sb && from < to && to <= st;
    let in_estack = from >= es && from < to && to <= ee;
    let in_wipe_stack = from >= ws && from < to && to <= wt;
    if in_main || in_estack || in_wipe_stack {
        let base = if in_main { sb } else if in_estack { es } else { ws };
        let low = core::cmp::max(base, from.saturating_sub(WIPE_STACK_GUARD) & !0xF);
        #[cfg(feature = "test-anchors")]
        let before = probe_count(from, to, b"AURORA_WIPE_FRAME_PROBE_7f3a9c");
        #[cfg(feature = "test-anchors")]
        let gap_before = probe_count(low, to, b"AURORA_WIPE_GAP_PROBE_7f3a9d");
        scrub(low, to);
        clean_invalidate(low, to);
        r.bytes += to - low;
        #[cfg(feature = "test-anchors")]
        {
            let after = probe_count(from, to, b"AURORA_WIPE_FRAME_PROBE_7f3a9c");
            let gap_after = probe_count(low, to, b"AURORA_WIPE_GAP_PROBE_7f3a9d");
            let probe_at = WIPE_PROBE_ADDR.load(Ordering::SeqCst);
            let probe_in_range = probe_at >= from && probe_at.saturating_add(32) <= to;
            let gap_at = WIPE_GAP_PROBE_ADDR.load(Ordering::SeqCst);
            let gap_in_range = gap_at >= low && gap_at.saturating_add(32) <= from;
            println!(
                "[wipe] returned wipe-frame scrub: probe before {} after {} in-range {}; gap before {} after {} in-range {}",
                before, after, probe_in_range, gap_before, gap_after, gap_in_range
            );
        }
    }
    r.cycles = cntpct().wrapping_sub(start);
    crate::exceptions::restore_irqs(WIPE_SAVED_DAIF.load(Ordering::SeqCst));
    r
}

/// Wipe and print a one-line report. Shared by the shell, syscall, and shutdown.
pub fn wipe_and_report() -> WipeReport {
    let r = wipe();
    if generation() == 1 && crate::smp::online_count() > 1 {
        println!("[smp] secondary cores parked (stop mask {:#x})", crate::smp::parked_mask());
    }
    println!(
        "[wipe] scrubbed {} bytes (key+vault+frames+net+heap+stack) in {} cycles ({} us at {} Hz), caches flushed",
        r.bytes,
        r.cycles,
        r.micros(),
        r.freq_hz
    );
    r
}
