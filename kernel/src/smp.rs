//! First-stage SMP support.
//!
//! Boot CPU brings up the other three Cortex-A72 cores.  QEMU `virt` uses
//! PSCI over HVC; the Raspberry Pi 4 firmware device tree uses spin-table
//! release addresses.  Secondary cores have their own boot stacks, enable the
//! shared kernel page tables, configure their banked GIC CPU interface, and
//! wait for SGIs.  They do not participate in the task scheduler yet.

use core::sync::atomic::{AtomicU32, Ordering};

use crate::{exceptions, gic, mmu, println};

extern "C" { fn smp_secondary_entry(); }

pub const MAX_CPUS: usize = 4;
pub const SGI_IPI_TEST: u32 = 0;
pub const SGI_TLB_SHOOTDOWN: u32 = 1;
pub const SGI_STOP: u32 = 2;

const STACK_SIZE: usize = 64 * 1024;

#[repr(align(16))]
#[allow(dead_code)]
pub struct CoreStack([u8; STACK_SIZE]);

#[no_mangle]
pub static mut SMP_STACKS: [CoreStack; MAX_CPUS] =
    [const { CoreStack([0; STACK_SIZE]) }; MAX_CPUS];

static ONLINE_MASK: AtomicU32 = AtomicU32::new(1);
static IPI_ACK_MASK: AtomicU32 = AtomicU32::new(0);
static TLB_ACK_MASK: AtomicU32 = AtomicU32::new(0);
static STOP_MASK: AtomicU32 = AtomicU32::new(0);
static SHUTDOWN_MASK: AtomicU32 = AtomicU32::new(0);

core::arch::global_asm!(
    r#"
.section .text
.global smp_secondary_entry
smp_secondary_entry:
    // Read our affinity and choose a private 64 KiB boot stack.  The BSS was
    // already zeroed by the boot CPU before PSCI CPU_ON was issued.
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
"#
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
        let Some(addr) = release_address(cpu) else { continue };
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
    if started >= MAX_CPUS as u32 { (1 << MAX_CPUS) - 1 } else { 1 }
}

pub fn start_and_test() -> bool {
    if online_count() > 1 {
        return true;
    }
    let boot = cpu_id();
    if boot != 0 {
        return false;
    }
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
            let rc = psci_cpu_on(cpu as u64, entry, 0);
            if rc == 0 {
                started |= 1 << cpu;
            }
        }
        if started == 1 {
            return false; // single-vCPU QEMU; no secondary exists
        }
        if !wait_mask(&ONLINE_MASK, started) {
            println!("[smp] timeout waiting for secondary cores (online mask {:#x})", online_mask());
            return false;
        }
    }

    let mask = ONLINE_MASK.load(Ordering::Acquire);
    println!("[smp] {} CPUs online (mask {:#x})", mask.count_ones(), mask);
    if mask.count_ones() != MAX_CPUS as u32 {
        return false;
    }

    // 1. All secondary cores must receive and acknowledge an SGI.
    IPI_ACK_MASK.store(0, Ordering::Release);
    gic::send_sgi(SGI_IPI_TEST, mask & !1);
    if !wait_mask(&IPI_ACK_MASK, mask & !1) {
        println!("[smp] timeout waiting for IPI acknowledgements");
        return false;
    }
    println!("[smp] IPI acknowledged by all secondary cores");

    // 2. Ask every secondary core to invalidate its TLB, as a shootdown would.
    TLB_ACK_MASK.store(0, Ordering::Release);
    gic::send_sgi(SGI_TLB_SHOOTDOWN, mask & !1);
    if !wait_mask(&TLB_ACK_MASK, mask & !1) {
        println!("[smp] timeout waiting for TLB shootdown acknowledgements");
        return false;
    }
    println!("[smp] TLB shootdown acknowledged by all secondary cores");

    // 3. Stop/quiet the secondary cores before returning to the single-core
    // scheduler demo.  They will not be used by the task scheduler in this
    // first-stage implementation.
    STOP_MASK.store(0, Ordering::Release);
    gic::send_sgi(SGI_STOP, mask & !1);
    if !wait_mask(&STOP_MASK, mask & !1) {
        println!("[smp] timeout stopping secondary cores");
        return false;
    }
    println!("[smp] secondary cores parked");
    true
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
        SGI_STOP => {
            STOP_MASK.fetch_or(1 << cpu_id(), Ordering::Release);
            true
        }
        _ => false,
    }
}

/// Called in the SGI handler after the GIC EOI for a stop SGI.  Never returns.
pub fn halt_forever() -> ! {
    SHUTDOWN_MASK.fetch_or(1 << cpu_id(), Ordering::Release);
    unsafe { core::arch::asm!("msr daifset, #2", options(nostack)) };
    loop {
        unsafe { core::arch::asm!("wfe", options(nostack)) };
    }
}

/// Called from the secondary entry after the shared page tables are enabled.
/// It must not take any lock shared with early boot until this core is fully
/// configured; it only touches its own GIC CPU interface and dedicated stack.
#[no_mangle]
pub extern "C" fn smp_secondary_main(cpu: usize) -> ! {
    if cpu == 0 || cpu >= MAX_CPUS {
        halt_forever();
    }
    mmu::enable_secondary();
    gic::init_cpu();
    gic::enable(SGI_IPI_TEST);
    gic::enable(SGI_TLB_SHOOTDOWN);
    gic::enable(SGI_STOP);
    exceptions::enable_irqs();
    println!("[smp] cpu {} online", cpu);
    ONLINE_MASK.fetch_or(1 << cpu, Ordering::Release);
    loop {
        unsafe { core::arch::asm!("wfi", options(nostack)) };
    }
}

/// Wipe hook.  The secondary stacks live outside the scheduler/stack regions,
/// so the normal and forced wipe paths scrub them explicitly.  The cores are
/// parked after the bring-up self-test and are not running schedulable tasks.
pub fn on_wipe() {
    let (start, end) = stack_region();
    crate::zeroize::bytes(unsafe { core::slice::from_raw_parts_mut(start as *mut u8, end - start) });
    SHUTDOWN_MASK.store(0, Ordering::Release);
    STOP_MASK.store(0, Ordering::Release);
    IPI_ACK_MASK.store(0, Ordering::Release);
    TLB_ACK_MASK.store(0, Ordering::Release);
}
