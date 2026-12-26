//! Pinned kernel tasks on PSCI or Pi spin-table CPUs until the first wipe.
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

static ONLINE_MASK: AtomicU32 = AtomicU32::new(1);
static IPI_ACK_MASK: AtomicU32 = AtomicU32::new(0);
static TLB_ACK_MASK: AtomicU32 = AtomicU32::new(0);
static RELEASED: AtomicU32 = AtomicU32::new(1);
#[no_mangle]
static SHUTDOWN_MASK: AtomicU32 = AtomicU32::new(0);

core::arch::global_asm!(
    r#"
.section .text
// Secondary faults cannot borrow the BSP exception or panic stack.
.global secondary_fatal
secondary_fatal:
    msr     daifset, #0xf
    ldr     x0, ={sgir}
    mov     w1, #0x10000
    add     w1, w1, #3
    str     w1, [x0]
.global secondary_park
secondary_park:
    msr     daifset, #0xf
    dsb     sy
    mrs     x0, mpidr_el1
    and     x0, x0, #0xff
    mov     w1, #1
    lsl     w1, w1, w0
    ldr     x0, =SHUTDOWN_MASK
2:
    ldxr    w2, [x0]
    orr     w2, w2, w1
    stlxr   w3, w2, [x0]
    cbnz    w3, 2b
3:
    wfe
    b       3b
.global smp_secondary_entry
smp_secondary_entry:
    // Read our affinity and choose a private 64 KiB boot stack.  The BSS was
    // already zeroed by the boot CPU before PSCI CPU_ON was issued.
    msr     daifset, #0xf
    mrs     x0, mpidr_el1
    and     x1, x0, #0xff
    cmp     x1, #4
    b.hs    .Lsec_park
    ldr     x2, =SMP_STACKS
    add     x2, x2, x1, lsl #16
    add     x2, x2, #65536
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
    ONLINE_MASK.load(Ordering::Acquire)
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
    v + 400_000_000 // roughly 1-4 seconds depending on the platform
}

fn wait_mask(mask: &AtomicU32, want: u32) -> bool {
    let deadline = spin_deadline();
    while mask.load(Ordering::Acquire) & want != want {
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
fn start_spin_table() -> u32 {
    let entry = smp_secondary_entry as *const () as u64;

    for cpu in 1..MAX_CPUS {
        let Some(addr) = release_address(cpu) else {
            continue;
        };
        RELEASED.fetch_or(1 << cpu, Ordering::Release);
        unsafe { core::ptr::write_volatile(addr as *mut u64, entry) };
        // The boot CPU has caches on; the firmware spin loop watches memory.
        // Clean the line to the point of coherency before the DSB/SEV.
        unsafe { core::arch::asm!("dc cvac, {a}", a = in(reg) addr, options(nostack)) };
        unsafe { core::arch::asm!("dsb ishst", options(nostack)) };
    }
    unsafe { core::arch::asm!("dsb sy", "sev", options(nostack)) };
    for _ in 0..100_000_000 {
        let m = ONLINE_MASK.load(Ordering::Acquire);
        if m == (1 << MAX_CPUS) - 1 {
            break;
        }
        core::hint::spin_loop();
    }
    let started = ONLINE_MASK.load(Ordering::Acquire).count_ones();
    if started >= MAX_CPUS as u32 {
        (1 << MAX_CPUS) - 1
    } else {
        1
    }
}

pub fn start_and_test() -> bool {
    if online_count() > 1 {
        return true;
    }
    let boot = cpu_id();
    if boot != 0 {
        return false;
    }
    gic::enable(3);
    #[cfg(feature = "raspi4")]
    {
        // The boot CPU has already enabled MMU and ran init.  Publish entry
        // addresses for the firmware spin-table loop and wait for all cores.
        let mask = start_spin_table();
        if mask == 1 {
            println!("[smp] secondary cores did not start");
            return false;
        }
    }
    #[cfg(not(feature = "raspi4"))]
    {
        let entry = smp_secondary_entry as *const () as u64;
        let mut started = 1u32;
        for cpu in 1..MAX_CPUS {
            exceptions::without_irqs(|| {
                if psci_cpu_on(cpu as u64, entry, 0) == 0 {
                    started |= 1 << cpu;
                    RELEASED.store(started, Ordering::Release);
                }
            });
        }
        if started == 1 {
            return false; // single-vCPU QEMU; no secondary exists
        }
        if !wait_mask(&ONLINE_MASK, started) {
            println!(
                "[smp] timeout waiting for secondary cores (online mask {:#x})",
                online_mask()
            );
            return false;
        }
    }

    let mask = ONLINE_MASK.load(Ordering::Acquire);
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
        return false;
    }
    println!("[smp] TLB shootdown acknowledged by all secondary cores");
    probe::run(mask);
    true
}

mod probe;

pub fn parked_mask() -> u32 {
    SHUTDOWN_MASK.load(Ordering::Acquire)
}

pub fn stop_others() {
    let peers = RELEASED.load(Ordering::Acquire) & !1;
    if peers == 0 || SHUTDOWN_MASK.load(Ordering::Acquire) & peers == peers {
        return;
    }
    // A CPU may still be configuring its banked interrupt interface.
    while (online_mask() | parked_mask()) & peers != peers {
        core::hint::spin_loop();
    }
    gic::send_sgi(SGI_STOP, peers);
    // No timeout may authorize scrubbing an unacknowledged CPU's stack.
    while SHUTDOWN_MASK.load(Ordering::Acquire) & peers != peers {
        core::hint::spin_loop();
    }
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

/// Called in the SGI handler after the GIC EOI for a stop SGI.  Never returns.
pub fn halt_forever() -> ! {
    unsafe { core::arch::asm!("b secondary_park", options(noreturn, nostack)) }
}

#[no_mangle]
pub extern "C" fn smp_secondary_main(cpu: usize) -> ! {
    mmu::enable_secondary();
    gic::init_cpu();
    for sgi in [SGI_IPI_TEST, SGI_TLB_SHOOTDOWN, SGI_STOP] {
        gic::enable(sgi);
    }
    crate::sched::init_boot_task();
    crate::timer::init();
    ONLINE_MASK.fetch_or(1 << cpu, Ordering::Release);
    exceptions::enable_irqs();
    probe::idle()
}
