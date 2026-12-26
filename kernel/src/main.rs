//! Aurora: a real bootable aarch64 (ARM64) kernel for the QEMU `virt` machine.
//!
//! Boot flow: `boot.rs` (_start) parks secondary cores, drops to EL1, sets up the
//! stack and BSS, then calls `kernel_main`. From there the kernel brings up the
//! UART, the allocators, the MMU, the interrupt controller and timer, spawns
//! several tasks under a preemptive round-robin scheduler, exercises syscalls,
//! and hands control to an interactive UART shell.

#![no_std]
#![no_main]
#![cfg_attr(feature = "raspi4-selftest", allow(dead_code))]

extern crate alloc;

mod aes_gcm;
mod amnesia;
mod aspace;
#[cfg(feature = "attested-session")]
mod attested_session;
mod bigint;
mod boot;
mod broker;
#[cfg(feature = "raspi4-bootlog")]
mod bootlog;
mod bundle;
mod certchain;
mod crypto;
mod ecdsa_p256;
mod ecdsa_p384;
mod ecdh_p384;
mod ed25519;
mod kex;
mod mlkem;
mod entropy;
mod exceptions;
mod frame_alloc;
mod gic;
mod heap;
#[cfg(feature = "health-experiment")]
mod health;
#[cfg(feature = "health-experiment")]
mod one_shot;
#[cfg(feature = "room-experiment")]
mod room;
#[cfg(feature = "room-experiment")]
mod room_io;
mod history;
mod isolation;
mod kindling;
mod console;
mod mem;
mod mmu;
mod native_task;
mod net;
mod netcap;
mod persistence;
#[cfg(feature = "raspi4-selftest")]
mod pi_observer;
mod proto;
mod ptable;
mod public_roots;
mod ocsp;
#[cfg(feature = "raspi4-rng200")]
mod rng200;
mod rsa;
mod rtc;
mod runqueue;
mod sched;
mod session;
mod sha2;
mod shell;
mod smp;
mod sync;
mod syscall;
mod timer;
mod tls;
mod trust_store;
mod uaccess;
mod uart;
mod vault;
mod virtio_reset;
mod wipe;
mod x25519;
mod x509;
mod zeroize;

use core::panic::PanicInfo;

const WORKER_STEPS: usize = 6;

#[no_mangle]
pub extern "C" fn kernel_main() -> ! {
    // Initialize the RAM log before the UART: a firmware-left PL011 can block.
    #[cfg(feature = "raspi4-bootlog")]
    bootlog::init();
    #[cfg(feature = "raspi4-bootlog")]
    bootlog::put(b'1');
    // On real silicon, LL/SC atomics on translation-off Device-typed memory can
    // never acquire the lock. Turn on the identity map before UART takes the
    // first SpinLock; QEMU TCG hides that hardware behavior. The virt path keeps
    // its original order below.
    #[cfg(feature = "raspi4")]
    mmu::init();
    #[cfg(feature = "raspi4-bootlog")]
    bootlog::put(b'4');
    uart::init();
    #[cfg(feature = "raspi4-bootlog")]
    bootlog::put(b'2');
    banner();
    #[cfg(feature = "raspi4-bootlog")]
    bootlog::put(b'3');

    // Allocators first so the rest of the kernel can use the heap.
    mem::init();
    println!(
        "[boot] heap {} KiB, frame pool {} frames",
        mem::heap_total() / 1024,
        mem::frames_total()
    );

    // Virtual memory (raspi4 already enabled it before its first SpinLock).
    #[cfg(not(feature = "raspi4"))]
    mmu::init();
    if let Some(now) = rtc::init().then(rtc::now_unix).flatten() {
        println!("[rtc] {} online, unix time {}", rtc::NAME, now);
    } else {
        println!("[rtc] {} absent: secure HTTPS will reject (no wall-clock date checks)", rtc::NAME);
    }
    if mmu::is_enabled() {
        println!("[boot] MMU enabled (identity map, 1 GiB blocks, caches on)");
        if mmu::is_mapped(crate::wipe::shell_wipe_guard_page()) {
            println!("[boot] BAD: dedicated wipe guard page is mapped");
        } else {
            println!("[boot] dedicated wipe guard page is unmapped");
        }
    } else {
        println!("[boot] MMU FAILED to enable");
    }

    // Prove the global allocator works with dynamic types.
    heap_demo();
    // Prove the physical frame allocator works.
    frame_demo();

    // Interrupt controller and periodic timer.
    gic::init();
    timer::init();
    println!("[boot] GICv2 up, generic timer at {} Hz", timer::TICK_HZ);

    // Scheduler: register the boot context as task 0, then spawn workers.
    sched::init_boot_task();
    #[cfg(feature = "attested-session")]
    if cfg!(feature = "attested-session") {
        exceptions::enable_irqs();
        attested_session::run();
    }
    #[cfg(feature = "raspi4-genet-loopback")]
    if cfg!(feature = "raspi4-genet-loopback") {
        net::genet::loopback::run();
    }
    #[cfg(feature = "health-experiment")]
    if cfg!(feature = "health-experiment") {
        exceptions::enable_irqs();
        #[cfg(feature = "room-experiment")]
        if cfg!(feature = "room-experiment") {
            room_io::run();
        }
        one_shot::run();
    }
    sched::spawn(worker, 0);
    sched::spawn(worker, 1);
    println!("[boot] scheduler ready with {} tasks", sched::task_count());

    // Turn on interrupts: preemption starts now.
    exceptions::enable_irqs();
    println!("[boot] interrupts enabled\n");

    // Wait for the first timer interrupt to prove IRQs fire.
    while timer::ticks() == 0 {
        core::hint::spin_loop();
    }
    println!("[timer] first IRQ received at tick {}", timer::ticks());

    // Let the two worker tasks run to completion, yielding the CPU to them. Their
    // interleaved output demonstrates the scheduler switching contexts.
    println!("[demo] letting worker tasks run:");
    while sched::runnable_count() > 1 {
        syscall::sys_yield();
    }
    println!(
        "[demo] both workers finished after {} ticks",
        timer::ticks()
    );

    let smp_boot = cfg!(any(not(feature = "raspi4"), feature = "raspi4-hw-selftest"));
    if smp_boot && !smp::start_and_test() {
        smp::stop_others();
        println!("[smp] continuing on CPU 0 (stop mask {:#x})", smp::parked_mask());
    }

    // Demonstrate a syscall round-trip from the running task.
    let t = syscall::sys_gettime();
    println!("[syscall] gettime -> {} ticks", t);
    let n = syscall::sys_write(b"[syscall] write ok\n");
    println!("[syscall] write returned {}", n);

    // The headline: prove a full agent session runs and leaves RAM clean.
    let _ = amnesia::prove();

    // Prove the EL0/EL1 hardware boundary: a user task faults on kernel RAM.
    isolation::run_el0_probe();
    isolation::run_user_runtime_demo();

    if !cfg!(feature = "raspi4") {
        console::init();
    }
    // Hand off to the interactive shell. In headless boot tests, commands are
    // piped in over the UART and the `exit` command powers the machine off.
    #[cfg(not(feature = "raspi4-selftest"))]
    {
        println!("\n[shell] interactive console ready. Type 'help'.");
        shell::run();
    }
    #[cfg(feature = "raspi4-selftest")]
    {
        println!("\n[raspi4-selftest] running built-in command sequence");
        run_raspi4_selftest();
    }
}

/// Drive the same commands as the QEMU raspi4 smoke test without UART input.
/// The final normal syscall exit path wipes session RAM and resets the board.
#[cfg(feature = "raspi4-selftest")]
fn run_raspi4_selftest() -> ! {
    pi_observer::check_devices();
    for line in [
        "help",
        "session start",
        "compute 40 + 2",
        "vault put r4-key raspi4-smoke-secret",
        "vault get r4-key",
    ] {
        shell::exec(line);
    }
    // The interactive `wipe` command now restarts the shell on a dedicated
    // stack (and blocks on UART). The headless selftest must stay noninteractive,
    // so use the returning wipe entry directly for this internal step.
    pi_observer::measure_wipe();
    let _ = shell::exec("uptime");
    let _ = shell::exec("exit");
    syscall::sys_exit(0);
}

fn banner() {
    println!();
    println!("======================================================");
    println!("  Aurora aarch64 kernel  (v{})", env!("CARGO_PKG_VERSION"));
    println!("  Tails for agents: amnesic, encrypted, RAM-only");
    println!("======================================================");
}

fn heap_demo() {
    use alloc::boxed::Box;
    use alloc::string::String;
    use alloc::vec::Vec;

    let boxed = Box::new(0xA5A5_u64);
    let mut v: Vec<u64> = Vec::new();
    for i in 0..128 {
        v.push(i * i);
    }
    let s = String::from("dynamic allocation works");
    let sum: u64 = v.iter().sum();
    println!(
        "[heap] Box={:#x}, Vec(len {}) sum={}, String=\"{}\"",
        *boxed,
        v.len(),
        sum,
        s
    );
}

fn frame_demo() {
    let a = mem::alloc_frame();
    let b = mem::alloc_frame();
    match (a, b) {
        (Some(a), Some(b)) => {
            println!(
                "[frames] allocated {:#x} and {:#x}, {} of {} free",
                a,
                b,
                mem::frames_free(),
                mem::frames_total()
            );
            mem::free_frame(a);
            mem::free_frame(b);
            println!("[frames] freed both, {} free again", mem::frames_free());
        }
        _ => println!("[frames] allocation failed"),
    }
}

extern "C" fn worker(arg: usize) -> ! {
    let name = if arg == 0 { "task-A" } else { "task-B" };
    for i in 0..WORKER_STEPS {
        println!("[{}] step {} (tick {})", name, i, timer::ticks());
        // Burn cycles so the timer can preempt us mid-step, then also yield
        // cooperatively so progress interleaves deterministically.
        let mut acc = 0u64;
        for k in 0..1_500_000u64 {
            acc = acc.wrapping_add(k);
            core::hint::black_box(acc);
        }
        syscall::sys_yield();
    }
    println!("[{}] done", name);
    syscall::sys_exit(0);
}

#[repr(align(64))]
#[allow(dead_code)]
struct PanicWipeStack([u8; 32 * 1024]);

// The panic path cannot use the stack whose live frames it is trying to erase.
// The final stackless halt clears this scratch after emitting the report.
#[no_mangle]
static mut PANIC_WIPE_STACK: PanicWipeStack = PanicWipeStack([0; 32 * 1024]);

core::arch::global_asm!(
    r#"
.macro CLEAR_PANIC_SIMD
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

.global panic_wipe_entry
panic_wipe_entry:
    mrs     x9, mpidr_el1
    tst     x9, #0xff
    b.ne    secondary_fatal
    mov     x0, xzr
    mov     x1, xzr

.global fault_wipe_entry
fault_wipe_entry:
    // Keep only the exception stack address, kind and exception class.
    msr     daifset, #0xf
    mrs     x2, esr_el1
    lsr     x2, x2, #26
    msr     esr_el1, xzr
    msr     far_el1, xzr
    msr     elr_el1, xzr
    msr     spsr_el1, xzr
    msr     tpidr_el0, xzr
    msr     tpidr_el1, xzr
    msr     sp_el0, xzr
    ldr     x9, =PANIC_WIPE_STACK
    add     x9, x9, #32768
    mov     sp, x9
    .irp    reg, x3,x4,x5,x6,x7,x8,x9,x10,x11,x12,x13,x14,x15,x16,x17,x18,x19,x20,x21,x22,x23,x24,x25,x26,x27,x28,x29,x30
    mov     \reg, xzr
    .endr
    CLEAR_PANIC_SIMD
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      wipe_forced
    .irp    reg, x1,x2,x3,x4,x5,x6,x7,x8,x9,x10,x11,x12,x13,x14,x15,x16,x17,x18,x22,x23,x24,x25,x26,x27,x28,x29,x30
    mov     \reg, xzr
    .endr
    CLEAR_PANIC_SIMD
    cbz     x19, panic_after_wipe
    mov     x1, x19
    mov     x2, x20
    mov     x3, x21
    bl      fault_after_wipe
    b       .
"#
);

extern "C" {
    fn panic_wipe_entry() -> !;
}

#[no_mangle]
extern "C" fn panic_after_wipe(scrubbed: usize) -> ! {
    uart::terminal_line(format_args!(
        "\n[panic] session RAM wiped ({} bytes, forced lock-free) on wipe stack, halting",
        scrubbed
    ));
    wipe::retire_after_fault()
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    // A panic is a kill-switch trigger. Do the lock-free wipe first: the panic
    // may have interrupted a vault, heap or UART operation and taking any of
    // those locks here would deadlock before the secret-bearing memory is gone.
    // The exception vectors mask IRQs in hardware; an explicit panic does not,
    // so mask them here before a timer tick can reschedule onto the wiped heap.
    exceptions::disable_irqs();
    unsafe { panic_wipe_entry() }
}
