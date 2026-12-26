//! GICv2 interrupt controller. QEMU `virt` defaults to 0x0800_0000 /
//! 0x0801_0000; BCM2711's GIC-400 is used with the `raspi4` feature.

#[cfg(feature = "raspi4")]
const GICD_BASE: usize = 0xff84_1000;
#[cfg(not(feature = "raspi4"))]
const GICD_BASE: usize = 0x0800_0000;
#[cfg(feature = "raspi4")]
const GICC_BASE: usize = 0xff84_2000;
#[cfg(not(feature = "raspi4"))]
const GICC_BASE: usize = 0x0801_0000;

// Distributor registers.
const GICD_CTLR: usize = 0x000;
const GICD_ISENABLER: usize = 0x100;
const GICD_IPRIORITYR: usize = 0x400;
const GICD_SGIR: usize = 0xF00;
pub const SGIR_ADDRESS: usize = GICD_BASE + GICD_SGIR;

// CPU interface registers.
const GICC_CTLR: usize = 0x000;
const GICC_PMR: usize = 0x004;
const GICC_IAR: usize = 0x00C;
const GICC_EOIR: usize = 0x010;

#[inline]
unsafe fn gicd(off: usize) -> *mut u32 {
    (GICD_BASE + off) as *mut u32
}

#[inline]
unsafe fn gicc(off: usize) -> *mut u32 {
    (GICC_BASE + off) as *mut u32
}

pub fn init() {
    unsafe {
        // Enable the distributor.
        gicd(GICD_CTLR).write_volatile(1);
    }
    init_cpu();
}

/// Configure the calling CPU's banked GICv2 CPU interface.  Every secondary
/// core must run this before it can acknowledge SGIs or its timer PPI.
pub fn init_cpu() {
    unsafe {
        gicc(GICC_PMR).write_volatile(0xFF);
        gicc(GICC_CTLR).write_volatile(1);
    }
}

/// Send a software-generated interrupt to the CPU bitmask in `targets` through
/// the distributor's SGIR (target-list filter, GICv2).
pub fn send_sgi(intid: u32, targets: u32) {
    let value = ((targets & 0xFF) << 16) | (intid & 0xF);
    unsafe { core::arch::asm!("dsb ishst", options(nostack)) };
    unsafe { gicd(GICD_SGIR).write_volatile(value) };
    unsafe { core::arch::asm!("dsb ishst", options(nostack)) };
}

/// Enable an interrupt id (PPI or SPI) and give it the highest priority.
pub fn enable(intid: u32) {
    unsafe {
        let reg = GICD_ISENABLER + (intid as usize / 32) * 4;
        gicd(reg).write_volatile(1 << (intid % 32));
        // IPRIORITYR is byte-addressed; write 0 (highest) for this id.
        let pri = (GICD_IPRIORITYR + intid as usize) as *mut u8;
        pri.write_volatile(0x00);
    }
}

/// Read the interrupt acknowledge register (returns the full IAR value).
pub fn acknowledge() -> u32 {
    unsafe { gicc(GICC_IAR).read_volatile() }
}

/// Signal end-of-interrupt for a previously acknowledged IAR value.
pub fn end_of_interrupt(iar: u32) {
    unsafe { gicc(GICC_EOIR).write_volatile(iar) }
}
