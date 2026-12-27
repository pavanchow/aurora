//! Pinned kernel and user tasks on PSCI or Pi spin-table CPUs with session-scoped restart.
use core::sync::atomic::{AtomicU32, Ordering};

use crate::{exceptions, gic, mmu, println};

extern "C" {
    fn smp_secondary_entry();
}

pub const MAX_CPUS: usize = 4;
pub const SGI_IPI_TEST: u32 = 0;
pub const SGI_TLB_SHOOTDOWN: u32 = 1;
pub const SGI_STOP: u32 = 2;

const STACK_SIZE: usize = 64 * 1024;

#[repr(align(16))]
#[allow(dead_code)]
pub struct CoreStack([u8; STACK_SIZE]);

#[no_mangle]
pub static mut SMP_STACKS: [CoreStack; MAX_CPUS] = [const { CoreStack([0; STACK_SIZE]) }; MAX_CPUS];

// Translation and banked hardware setup only. Never used for tasks or IRQs.
#[repr(align(4096))]
struct SetupStacks {
    _stacks: [[u8; 4096]; MAX_CPUS],
}

#[no_mangle]
static mut SMP_SETUP: SetupStacks = SetupStacks {
    _stacks: [[0; 4096]; MAX_CPUS],
};

mod admission;
static ADMISSION: admission::Admission = admission::Admission::new();
#[cfg(feature = "smp-stop-test")]
static INJECT_RESTART_FAULT: AtomicU32 = AtomicU32::new(0);
#[no_mangle]
static RESUMED: AtomicU32 = AtomicU32::new(0);
#[no_mangle]
static PEER_FATAL: AtomicU32 = AtomicU32::new(0);
static IPI_ACK_MASK: AtomicU32 = AtomicU32::new(0);
static TLB_ACK_MASK: AtomicU32 = AtomicU32::new(0);
#[no_mangle]
static SHUTDOWN_MASK: AtomicU32 = AtomicU32::new(0);

core::arch::global_asm!(
    r#"
.section .text
// Secondary faults cannot borrow the BSP exception or panic stack.
.global secondary_fatal
secondary_fatal:
    msr     daifset, #0xf
    ldr     x0, =PEER_FATAL
    mov     w1, #1
    stlr    w1, [x0]
    dsb     sy
    ldr     x0, ={sgir}
    mov     w1, #0x10000
    add     w1, w1, #3
    str     w1, [x0]
.global secondary_park
secondary_park:
    msr     daifset, #0xf
    msr     cntp_ctl_el0, xzr
    msr     tpidr_el1, xzr
    msr     elr_el1, xzr
    msr     spsr_el1, xzr
    msr     far_el1, xzr
    msr     esr_el1, xzr
    msr     tpidr_el0, xzr
    msr     sp_el0, xzr
    ldr     x0, =aurora_kernel_root
    dsb     sy
    msr     ttbr0_el1, x0
    isb
    tlbi    vmalle1
    dsb     sy
    isb
    .irp    reg, x2,x3,x4,x5,x6,x7,x8,x9,x10,x11,x12,x13,x14,x15,x16,x17,x18,x19,x20,x21,x22,x23,x24,x25,x26,x27,x28,x29,x30
    mov     \reg, xzr
    .endr
    .irp    n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    .inst   0x4f00e400 + \n
    .endr
    .inst   0xd51b441f
    .inst   0xd51b443f
    msr     nzcv, xzr
    mrs     x0, mpidr_el1
    and     x0, x0, #0xff
    mov     w1, #1
    lsl     w1, w1, w0
    ldr     x2, =SMP_STACKS
    add     x2, x2, x0, lsl #16
    add     sp, x2, #65536
    ldr     x0, =SHUTDOWN_MASK
2:
    ldxr    w2, [x0]
    orr     w2, w2, w1
    stlxr   w3, w2, [x0]
    cbnz    w3, 2b
3:
    // Clearing the ACK is the only release. SEV alone cannot restart a CPU.
    ldar    w2, [x0]
    tst     w2, w1
    b.eq    smp_secondary_resume
    wfe
    b       3b
.global smp_secondary_entry
smp_secondary_entry:
    // A late CPU cannot use a wipe-owned stack before admission.
    msr     daifset, #0xf
    mrs     x0, mpidr_el1
    and     x1, x0, #0xff
    cmp     x1, #4
    b.hs    .Lsec_park
    ldr     x2, =SMP_SETUP
    add     x2, x2, x1, lsl #12
    add     x2, x2, #4096
    // SP_EL1 is banked from SP_EL2/SP_EL3; after the ERET it will be the live
    // stack, so set it explicitly before dropping exception levels.  When
    // already at EL1, `mov sp` has set SP_EL1 (QEMU PSCI enters at EL1).
    mrs     x3, CurrentEL
    lsr     x3, x3, #2
    mov     sp, x2
    cmp     x3, #1
    b.eq    1f
    msr     sp_el1, x2
1:
    mov     x19, x1
    msr     sp_el0, xzr

    // Secondary cores may enter at any of EL3/EL2/EL1 depending on firmware.
    mrs     x0, CurrentEL
    lsr     x0, x0, #2
    cmp     x0, #3
    b.ne    .Lsec_check_el2
    mov     x0, #0x501
    msr     scr_el3, x0
    mov     x0, #0x3c9
    msr     spsr_el3, x0
    adr     x0, .Lsec_check_el2
    msr     elr_el3, x0
    eret

.Lsec_check_el2:
    mrs     x0, CurrentEL
    lsr     x0, x0, #2
    cmp     x0, #2
    b.ne    .Lsec_el1
    mov     x0, #(1 << 31)
    orr     x0, x0, #(1 << 1)
    msr     hcr_el2, x0
    mrs     x0, cnthctl_el2
    orr     x0, x0, #3
    msr     cnthctl_el2, x0
    msr     cntvoff_el2, xzr
    ldr     x0, =0x30d00800
    msr     sctlr_el1, x0

    mov     x0, #0x3c5
    msr     spsr_el2, x0
    adr     x0, .Lsec_el1
    msr     elr_el2, x0
    eret

.Lsec_el1:
    mov     x0, #(1 << 20)
    msr     cpacr_el1, x0
    isb
    ldr     x0, =vector_table
    msr     vbar_el1, x0
    isb
    mov     x0, x19
    bl      smp_secondary_setup
    cbz     w0, .Lsec_park
    ldr     x2, =SMP_STACKS
    add     x2, x2, x19, lsl #16
    add     sp, x2, #65536
    bl      smp_secondary_main
.Lsec_park:
    wfe
    b       .Lsec_park
"#, sgir = const gic::SGIR_ADDRESS
);

#[inline]
pub fn cpu_id() -> usize {
    let mpidr: u64;
    unsafe { core::arch::asm!("mrs {}, mpidr_el1", out(reg) mpidr) };
    (mpidr & 0xff) as usize
}

pub fn online_mask() -> u32 {
    ADMISSION.online()
}

pub fn online_count() -> usize {
    online_mask().count_ones() as usize
}

pub fn stack_region() -> (usize, usize) {
    let base = core::ptr::addr_of!(SMP_STACKS) as usize;
    (base, base + core::mem::size_of::<[CoreStack; MAX_CPUS]>())
}

#[cfg(not(feature = "raspi4"))]
fn psci_cpu_on(target: u64, entry: u64, context: u64) -> i64 {
    let ret: u64;
    unsafe {
        core::arch::asm!(
            "hvc #0",
            inout("x0") 0xC400_0003u64 => ret,
            in("x1") target,
            in("x2") entry,
            in("x3") context,
            options(nostack),
        );
    }
    ret as i64
}

fn spin_deadline() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, cntpct_el0", out(reg) v) };
    let hz: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) hz) };
    // The outer barrier must outlast a worker's one-second execution budget.
    v + 4 * hz
}

fn wait_mask(mask: &AtomicU32, want: u32) -> bool {
    wait_until(|| mask.load(Ordering::Acquire) & want == want)
}

fn wait_until(ready: impl Fn() -> bool) -> bool {
    let deadline = spin_deadline();
    while !ready() {
        let now: u64;
        unsafe { core::arch::asm!("mrs {}, cntpct_el0", out(reg) now) };
        if now > deadline {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

#[cfg(feature = "raspi4")]
fn release_address(cpu: usize) -> Option<usize> {
    // Raspberry Pi 4 firmware spin-table DT (BCM2711).  CPU0 is the boot CPU.
    // Addresses were read from the live board's device tree.
    const RELEASE: [usize; MAX_CPUS] = [0xd8, 0xe0, 0xe8, 0xf0];
    if cpu == 0 || cpu >= MAX_CPUS {
        None
    } else {
        Some(RELEASE[cpu])
    }
}

#[cfg(feature = "raspi4")]
fn start_spin_table() {
    let entry = smp_secondary_entry as *const () as u64;

    for cpu in 1..MAX_CPUS {
        let Some(addr) = release_address(cpu) else {
            continue;
        };
        unsafe { core::ptr::write_volatile(addr as *mut u64, entry) };
        // The boot CPU has caches on; the firmware spin loop watches memory.
        // Clean the line to the point of coherency before the DSB/SEV.
        unsafe { core::arch::asm!("dc cvac, {a}", a = in(reg) addr, options(nostack)) };
        unsafe { core::arch::asm!("dsb ishst", options(nostack)) };
    }
    unsafe { core::arch::asm!("dsb sy", "sev", options(nostack)) };
}

pub fn start_and_test() -> bool {
    if cpu_id() != 0 || ADMISSION.stopping() || online_count() > 1 {
        return false;
    }
    gic::enable(3);
    #[cfg(feature = "raspi4")]
    let expected = {
        start_spin_table();
        (1 << MAX_CPUS) - 1
    };
    #[cfg(not(feature = "raspi4"))]
    let expected = {
        let entry = smp_secondary_entry as *const () as u64;
        let mut accepted = 1u32;
        for cpu in 1..MAX_CPUS {
            if psci_cpu_on(cpu as u64, entry, 0) == 0 {
                accepted |= 1 << cpu;
            }
        }
        accepted
    };
    if expected == 1 {
        return false;
    }
    if !wait_until(|| online_mask() == expected) {
        println!(
            "[smp] online timeout (expected {:#x}, online {:#x})",
            expected,
            online_mask()
        );
        return false;
    }
    let mask = online_mask();
    println!("[smp] {} CPUs online (mask {:#x})", mask.count_ones(), mask);

    // 1. All secondary cores must receive and acknowledge an SGI.
    IPI_ACK_MASK.store(0, Ordering::Release);
    gic::send_sgi(SGI_IPI_TEST, mask & !1);
    if !wait_mask(&IPI_ACK_MASK, mask & !1) {
        println!("[smp] timeout waiting for IPI acknowledgements");
        return false;
    }
    println!("[smp] IPI acknowledged by all secondary cores");

    mmu::invalidate_local_tlb();
    TLB_ACK_MASK.store(0, Ordering::Release);
    gic::send_sgi(SGI_TLB_SHOOTDOWN, mask & !1);
    if !wait_mask(&TLB_ACK_MASK, mask & !1) {
        println!("[smp] timeout waiting for TLB acknowledgements");
        return false;
    }
    println!("[smp] TLB shootdown acknowledged by all secondary cores");
    probe::run(mask);
    ADMISSION.seal(mask)
}

mod probe;
mod service_state;
mod services;
pub(crate) mod task_state;
pub mod tasks;
pub mod user_probe;
pub mod users;

pub fn parked_mask() -> u32 {
    SHUTDOWN_MASK.load(Ordering::Acquire)
}

pub fn running_mask() -> u32 {
    if ADMISSION.stopping() {
        1
    } else {
        online_mask()
    }
}

pub fn resume_session() {
    assert_eq!(cpu_id(), 0);
    exceptions::without_irqs(|| {
        let peers = parked_mask();
        assert_eq!(PEER_FATAL.load(Ordering::Acquire), 0);
        if !ADMISSION.resume(peers) {
            return;
        }
        RESUMED.store(0, Ordering::Relaxed);
        // One store retires every old ACK before anyone can use the reset queues.
        SHUTDOWN_MASK.store(0, Ordering::Release);
        unsafe { core::arch::asm!("dsb sy", "sev", options(nostack)) };
        assert!(
            wait_until(|| {
                RESUMED.load(Ordering::Acquire) == peers || PEER_FATAL.load(Ordering::Acquire) != 0
            }),
            "peer restart failed"
        );
        assert_eq!(PEER_FATAL.load(Ordering::Acquire), 0);
        println!("[smp] session peers ready (mask {:#x})", online_mask());
    });
}

#[no_mangle]
extern "C" fn smp_secondary_resume() -> ! {
    #[cfg(feature = "smp-stop-test")]
    if cpu_id() == 3 && INJECT_RESTART_FAULT.load(Ordering::Acquire) != 0 {
        assert!(wait_mask(&RESUMED, 0x6));
        unsafe { core::arch::asm!("brk #0", options(noreturn)) };
    }
    mmu::invalidate_local_tlb();
    gic::init_cpu();
    crate::timer::init();
    exceptions::enable_irqs();
    crate::sync::assert_no_spin_guard_held();
    assert_eq!(crate::sched::task_count(), 1);
    assert_eq!(
        crate::sched::current_id(),
        crate::runqueue::task_id(cpu_id(), 0)
    );
    RESUMED.fetch_or(1 << cpu_id(), Ordering::Release);
    users::idle()
}

pub fn stop_others() {
    tasks::revoke_services(u32::MAX);
    let peers = ADMISSION.close();
    if peers == 0 || SHUTDOWN_MASK.load(Ordering::Acquire) & peers == peers {
        users::close();
        tasks::forget();
        return;
    }
    gic::send_sgi(SGI_STOP, peers);
    // If the IPI test failed, waiting peers also observe stop via WFE.
    unsafe { core::arch::asm!("dsb sy", "sev", options(nostack)) };
    // No timeout may authorize scrubbing an unacknowledged CPU's stack.
    while SHUTDOWN_MASK.load(Ordering::Acquire) & peers != peers {
        core::hint::spin_loop();
    }
    users::close();
    tasks::forget();
}

pub fn on_sgi(intid: u32) -> bool {
    match intid {
        SGI_IPI_TEST => {
            IPI_ACK_MASK.fetch_or(1 << cpu_id(), Ordering::Release);
            false
        }
        SGI_TLB_SHOOTDOWN => {
            mmu::invalidate_local_tlb();
            TLB_ACK_MASK.fetch_or(1 << cpu_id(), Ordering::Release);
            false
        }
        SGI_STOP => cpu_id() != 0,
        3 if cpu_id() == 0 => panic!("secondary fault"),
        _ => false,
    }
}

/// Park from the startup wait or after EOI for a stop SGI.
pub fn halt_forever() -> ! {
    unsafe { core::arch::asm!("b secondary_park", options(noreturn, nostack)) }
}

#[no_mangle]
pub extern "C" fn smp_secondary_setup(cpu: usize) -> bool {
    mmu::enable_secondary();
    gic::init_cpu();
    for sgi in [SGI_IPI_TEST, SGI_TLB_SHOOTDOWN, SGI_STOP] {
        gic::enable(sgi);
    }
    crate::timer::init();
    unsafe { core::arch::asm!("dsb sy", options(nostack)) };
    ADMISSION.join(cpu)
}

#[no_mangle]
pub extern "C" fn smp_secondary_main() -> ! {
    exceptions::enable_irqs();
    probe::idle()
}
