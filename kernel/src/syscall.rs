//! Syscalls via the `SVC` instruction.
//!
//! Tasks trap into the kernel with the syscall number in x8 and arguments in
//! x0..x5; the return value comes back in x0. The synchronous exception handler
//! routes SVCs here. `yield` and `exit` perform a context switch by returning a
//! different stack pointer to restore.

use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::exceptions::TrapFrame;
use crate::{aspace, println, sched, session, timer, uaccess, uart, wipe};

pub const SYS_WRITE: u64 = 0;
pub const SYS_YIELD: u64 = 1;
pub const SYS_GETTIME: u64 = 2;
pub const SYS_EXIT: u64 = 3;
pub const SYS_WIPE: u64 = 4;
pub const SYS_SESSION_START: u64 = 5;
pub const SYS_RUN_TASK: u64 = 6;
pub const SYS_MSG_SEND: u64 = 7;
pub const SYS_MSG_RECV: u64 = 8;
pub const SYS_REQUEST_CAP: u64 = 9;
pub const SYS_COMPUTE: u64 = 10;
const SYS_TEAM_SEND: u64 = 11;
const SYS_TEAM_RECV: u64 = 12;
const SYS_TEAM_MOVE: u64 = 13;

/// Error returned to EL0 when a supplied (ptr, len) fails validation. A large
/// sentinel value, distinct from any legitimate byte count.
const EFAULT: u64 = u64::MAX;
const EPERM: u64 = u64::MAX - 1;
static EL0_DENIED: AtomicU64 = AtomicU64::new(0);

/// Upper bound on an EL0-supplied buffer length. The user region is only two 4
/// KiB pages, so this sits far above any legitimate user buffer while still
/// catching absurd lengths early (and before any pointer arithmetic).
const MAX_USER_LEN: usize = 64 * 1024;

/// Validate an EL0-supplied `(ptr, len)` against the calling task's user region
/// before the kernel forms a slice from it. On failure, print a diagnostic and
/// return false so the caller can return `EFAULT` without ever dereferencing the
/// pointer. Only applied to syscalls entered from EL0; EL1 kernel callers pass
/// trusted kernel pointers and are not checked.
fn el0_range_ok(num: u64, ptr: usize, len: usize) -> bool {
    let (start, end) = aspace::active_range();
    if uaccess::range_in_region(ptr, len, start, end, MAX_USER_LEN)
        && aspace::access_ok(ptr, len, num == SYS_MSG_RECV)
    {
        return true;
    }
    let reason = if len > MAX_USER_LEN {
        "length exceeds max"
    } else if !uaccess::range_in_region(ptr, len, start, end, MAX_USER_LEN) {
        "range outside user region"
    } else if num == SYS_MSG_RECV {
        "write to user page not permitted"
    } else {
        "read from user page not permitted"
    };
    println!(
        "[uaccess] DENIED EL0 syscall {} ptr={:#x} len={}: {}, returning EFAULT",
        num, ptr, len, reason
    );
    false
}

/// Dispatch a syscall from the trap frame at `sp`. Returns the stack pointer to
/// restore (unchanged, except for `yield`/`exit` which switch tasks). `from_el0`
/// is true when the SVC was taken from a lower EL (an untrusted user task), which
/// gates the pointer validation on every syscall that forms a slice from an
/// EL0-supplied (ptr, len).
pub fn dispatch(sp: usize, from_el0: bool) -> usize {
    if from_el0 {
        if let Some(slot) = aspace::mobile::slot(sched::current_aspace()) {
            return crate::smp::tasks::dispatch(slot, sp);
        }
    }
    let frame = unsafe { &mut *(sp as *mut TrapFrame) };
    let num = frame.x[8];
    if from_el0 && crate::smp::users::active() {
        match num {
            SYS_TEAM_MOVE if crate::smp::users::move_task(frame) => return sched::exit_current(sp).0,
            SYS_TEAM_SEND | SYS_TEAM_RECV => {
                let word = (num == SYS_TEAM_SEND).then_some(frame.x[1]);
                frame.x[0] = crate::smp::users::exchange(frame.x[0], word);
                return sp;
            }
            SYS_YIELD if crate::smp::users::checkpoint(frame) => return sched::exit_current(sp).0,
            SYS_YIELD => {}
            SYS_GETTIME if session::time_granted() && sched::current_caps() & session::CAP_TIME != 0 => {}
            SYS_EXIT => crate::smp::users::observe_exit(frame.x[0]),
            _ => {
                frame.x[0] = EPERM;
                return sp;
            }
        }
    }
    if !from_el0 && crate::smp::cpu_id() != 0 && !matches!(num, SYS_YIELD | SYS_GETTIME | SYS_EXIT)
    {
        frame.x[0] = EPERM;
        return sp;
    }
    if from_el0 && !el0_allowed(num) {
        EL0_DENIED.fetch_add(1, Ordering::Relaxed);
        println!(
            "[syscall] DENIED EL0 syscall {}: capability not granted",
            num
        );
        frame.x[0] = EPERM;
        return sp;
    }
    if from_el0 {
        let required = match num {
            SYS_GETTIME => Some(session::CAP_TIME),
            SYS_MSG_SEND | SYS_MSG_RECV => Some(session::CAP_MSG),
            _ => None,
        };
        if let Some(cap) = required {
            if sched::current_caps() & cap == 0 {
                EL0_DENIED.fetch_add(1, Ordering::Relaxed);
                println!("[syscall] DENIED EL0 syscall {}: task lacks capability", num);
                frame.x[0] = EPERM;
                return sp;
            }
        }
    }

    match num {
        SYS_WRITE => {
            let ptr = frame.x[0] as *const u8;
            let len = frame.x[1] as usize;
            if from_el0 && !el0_range_ok(num, frame.x[0] as usize, len) {
                frame.x[0] = EFAULT;
                return sp;
            }
            let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
            let u = uart::UART.lock();
            for &b in bytes {
                if b == b'\n' {
                    u.put(b'\r');
                    u.put(b'\n');
                } else if b == b'\t' || b == b'\r' || (0x20..=0x7e).contains(&b) {
                    u.put(b);
                } else {
                    for esc in b"\\x" {
                        u.put(*esc);
                    }
                    for hi in [b >> 4, b & 0xf] {
                        u.put(if hi < 10 { b'0' + hi } else { b'a' + hi - 10 });
                    }
                }
            }
            frame.x[0] = len as u64;
            sp
        }
        SYS_YIELD => sched::switch(sp),
        SYS_GETTIME => {
            frame.x[0] = timer::ticks();
            sp
        }
        SYS_EXIT => {
            let (next_sp, id) = sched::exit_current(sp);
            if id == 0 {
                // The boot/shell task exiting means the demo is done. Leave no
                // trace: wipe the session RAM before powering off.
                println!("[shutdown] powering off (exit code {})", frame.x[0]);
                wipe::handoff(wipe::Next::Shutdown);
            }
            next_sp
        }
        SYS_WIPE => wipe::replace_svc(wipe::Next::Shell, frame.spsr),
        SYS_SESSION_START if session::is_active() => {
            wipe::replace_svc(wipe::Next::Replace, frame.spsr)
        }
        SYS_SESSION_START => {
            frame.x[0] = session::start();
            sp
        }
        SYS_RUN_TASK => {
            if from_el0 && !el0_range_ok(num, frame.x[0] as usize, frame.x[1] as usize) {
                frame.x[0] = EFAULT;
                return sp;
            }
            let name = str_arg(frame.x[0], frame.x[1]);
            frame.x[0] = session::run_task(name) as u64;
            sp
        }
        SYS_MSG_SEND => {
            let ptr = frame.x[0] as *const u8;
            let len = frame.x[1] as usize;
            if from_el0 && !el0_range_ok(num, frame.x[0] as usize, len) {
                frame.x[0] = EFAULT;
                return sp;
            }
            let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
            frame.x[0] = session::msg_send(bytes) as u64;
            sp
        }
        SYS_MSG_RECV => {
            let ptr = frame.x[0] as *mut u8;
            let cap = frame.x[1] as usize;
            if from_el0 && !el0_range_ok(num, frame.x[0] as usize, cap) {
                frame.x[0] = EFAULT;
                return sp;
            }
            let out = unsafe { core::slice::from_raw_parts_mut(ptr, cap) };
            frame.x[0] = session::msg_recv(out).map(|n| n as u64).unwrap_or(u64::MAX);
            sp
        }
        SYS_REQUEST_CAP => {
            frame.x[0] = session::request_capability(frame.x[0] as u32) as u64;
            sp
        }
        SYS_COMPUTE => {
            if from_el0 && !el0_range_ok(num, frame.x[0] as usize, frame.x[1] as usize) {
                frame.x[0] = EFAULT;
                return sp;
            }
            let src = str_arg(frame.x[0], frame.x[1]);
            frame.x[0] = session::compute(src) as u64;
            sp
        }
        _ => {
            frame.x[0] = u64::MAX; // ENOSYS
            sp
        }
    }
}

/// The default EL0 syscall surface. A user task can print, yield, read the tick,
/// message, and exit; it cannot wipe/restart the session, request capabilities,
/// run native tasks, start Kindling, or stack nested sessions without an explicit
/// future grant mechanism.
pub fn el0_denied_count() -> u64 {
    EL0_DENIED.load(Ordering::Relaxed)
}

fn el0_allowed(num: u64) -> bool {
    matches!(
        num,
        SYS_WRITE | SYS_YIELD | SYS_GETTIME | SYS_EXIT | SYS_MSG_SEND | SYS_MSG_RECV
    )
}

fn str_arg<'a>(ptr: u64, len: u64) -> &'a str {
    let bytes = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
    core::str::from_utf8(bytes).unwrap_or("")
}

// --- User-side wrappers ------------------------------------------------------

pub fn sys_write(bytes: &[u8]) -> usize {
    let ret: usize;
    unsafe {
        asm!(
            "svc #0",
            in("x8") SYS_WRITE,
            inout("x0") bytes.as_ptr() => ret,
            in("x1") bytes.len(),
            options(nostack),
        );
    }
    ret
}

pub fn sys_yield() {
    unsafe {
        asm!("svc #0", in("x8") SYS_YIELD, options(nostack));
    }
}

pub fn sys_gettime() -> u64 {
    let ret: u64;
    unsafe {
        asm!(
            "svc #0",
            in("x8") SYS_GETTIME,
            out("x0") ret,
            options(nostack),
        );
    }
    ret
}

pub fn sys_wipe() -> ! {
    unsafe { asm!("svc #0", in("x8") SYS_WIPE, options(noreturn, nostack)) }
}

pub fn sys_session_start() -> u64 {
    let ret: u64;
    unsafe {
        asm!("svc #0", in("x8") SYS_SESSION_START, out("x0") ret, options(nostack));
    }
    ret
}

pub fn sys_run_task(name: &str) -> bool {
    let ret: u64;
    unsafe {
        asm!(
            "svc #0",
            in("x8") SYS_RUN_TASK,
            inout("x0") name.as_ptr() as u64 => ret,
            in("x1") name.len(),
            options(nostack),
        );
    }
    ret != 0
}

pub fn sys_compute(src: &str) -> bool {
    let ret: u64;
    unsafe {
        asm!(
            "svc #0",
            in("x8") SYS_COMPUTE,
            inout("x0") src.as_ptr() as u64 => ret,
            in("x1") src.len(),
            options(nostack),
        );
    }
    ret != 0
}

pub fn sys_request_cap(cap: u32) -> bool {
    let ret: u64;
    unsafe {
        asm!(
            "svc #0",
            in("x8") SYS_REQUEST_CAP,
            inout("x0") cap as u64 => ret,
            options(nostack),
        );
    }
    ret != 0
}

pub fn sys_exit(code: u64) -> ! {
    unsafe {
        asm!(
            "svc #0",
            in("x8") SYS_EXIT,
            in("x0") code,
            options(noreturn, nostack),
        );
    }
}

/// Power off cleanly. QEMU `virt` provides PSCI SYSTEM_OFF; the BCM2711 board
/// uses its power-management block to request a halted/power-off reset.
#[cfg(not(feature = "raspi4"))]
pub fn shutdown() -> ! {
    unsafe {
        // PSCI_0_2 SYSTEM_OFF (64-bit calling convention).
        asm!("hvc #0", in("x0") 0x8400_0008_u64, options(nostack));
    }
    loop {
        unsafe { core::arch::asm!("wfe", options(nostack)) }
    }
}

/// Real BCM2711 reboot: arm the PM watchdog and request a full reset. This is
/// the same sequence as Linux's bcm2835 watchdog restart. It returns the board
/// to the firmware, where the one-shot tryboot flag is already cleared.
#[cfg(all(feature = "raspi4", feature = "raspi4-reboot"))]
pub fn shutdown() -> ! {
    const PM_BASE: usize = 0xfe10_0000;
    const PM_RSTC: usize = 0x1c;
    const PM_WDOG: usize = 0x24;
    const PM_PASSWORD: u32 = 0x5a00_0000;
    const PM_RSTC_WRCFG_CLR: u32 = 0xffff_ffcf;
    const PM_RSTC_WRCFG_FULL_RESET: u32 = 0x20;
    #[cfg(feature = "raspi4-bootlog")]
    crate::bootlog::flush();
    unsafe {
        core::ptr::write_volatile((PM_BASE + PM_WDOG) as *mut u32, PM_PASSWORD | 10);
        let mut val = core::ptr::read_volatile((PM_BASE + PM_RSTC) as *const u32);
        val &= PM_RSTC_WRCFG_CLR;
        val |= PM_PASSWORD | PM_RSTC_WRCFG_FULL_RESET;
        core::ptr::write_volatile((PM_BASE + PM_RSTC) as *mut u32, val);
    }
    loop {
        unsafe { core::arch::asm!("wfe", options(nostack)) }
    }
}

/// BCM2711 QEMU shutdown: select the "halt" reset partition (0x555), then request
/// a full reset through PM_RSTC. QEMU's bcm2835_powermgt turns that request into a
/// guest shutdown when PM_RSTS is 0x555, which is how its raspi4b machine exits.
/// Real boards use the `raspi4-reboot` path above.
#[cfg(all(feature = "raspi4", not(feature = "raspi4-reboot")))]
pub fn shutdown() -> ! {
    const PM_BASE: usize = 0xfe10_0000;
    const PM_RSTC: usize = 0x1c;
    const PM_RSTS: usize = 0x20;
    const PM_PASSWORD: u32 = 0x5a00_0000;
    const PM_RSTC_WRCFG_FULL_RESET: u32 = 0x20;
    const PM_RSTS_POWEROFF: u32 = 0x555;
    #[cfg(feature = "raspi4-bootlog")]
    crate::bootlog::flush();
    unsafe {
        core::ptr::write_volatile(
            (PM_BASE + PM_RSTS) as *mut u32,
            PM_PASSWORD | PM_RSTS_POWEROFF,
        );
        core::ptr::write_volatile(
            (PM_BASE + PM_RSTC) as *mut u32,
            PM_PASSWORD | PM_RSTC_WRCFG_FULL_RESET,
        );
    }
    loop {
        unsafe { core::arch::asm!("wfe", options(nostack)) }
    }
}
