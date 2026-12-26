use super::super::{Mmio, GENET};
use super::{exercise, Lease, Port, BUFFER, BYTES, PACKET, SLOTS};
use crate::{mem, println, syscall, timer};
use core::arch::asm;

static DMA: Lease = Lease::new();

fn scratch(offset: usize) -> *mut u8 {
    assert!(offset < BYTES);
    (mem::netbuf_region_range().0 + offset) as *mut u8
}

impl Port for Mmio {
    fn write(&mut self, reg: usize, value: u32) {
        assert!(reg.is_multiple_of(4) && reg <= 0x504c);
        unsafe {
            ((GENET + reg) as *mut u32).write_volatile(value);
            asm!("dsb sy", options(nostack));
        }
    }

    fn delay_us(&mut self, us: u32) -> bool {
        let frequency = timer::read_cntfrq();
        if frequency != 54_000_000 {
            return false;
        }
        let before = timer::counter();
        for _ in 0..4_000_000 {
            if timer::counter().wrapping_sub(before) >= u64::from(us) * 54 {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    fn zero(&mut self) {
        for i in (0..BYTES).step_by(8) {
            unsafe { scratch(i).cast::<u64>().write_volatile(0) };
        }
    }

    fn stage(&mut self, frame: &[u8; PACKET]) {
        for (i, b) in frame.iter().enumerate() {
            unsafe { scratch(SLOTS * BUFFER + i).write_volatile(*b) };
        }
    }

    fn publish(&mut self) {
        unsafe { asm!("dsb sy", options(nostack)) };
        for i in (0..BYTES).step_by(64) {
            unsafe { asm!("dc civac, {}", in(reg) scratch(i), options(nostack)) };
        }
        unsafe { asm!("dsb sy", options(nostack)) };
    }

    fn invalidate(&mut self) {
        unsafe { asm!("dsb sy", options(nostack)) };
        for i in (0..BYTES).step_by(64) {
            unsafe { asm!("dc ivac, {}", in(reg) scratch(i), options(nostack)) };
        }
        unsafe { asm!("dsb sy", options(nostack)) };
    }

    fn byte(&self, offset: usize) -> u8 {
        unsafe { scratch(offset).read_volatile() }
    }
}

pub(crate) fn on_wipe() -> bool {
    DMA.stop(&mut Mmio)
}

pub(crate) fn run() -> ! {
    assert_eq!(crate::smp::cpu_id(), 0);
    assert!(!crate::session::is_active());
    println!("[pi-loop] GENET local loopback, no session");
    let (start, end) = mem::netbuf_region_range();
    let result = exercise(&DMA, &mut Mmio, start, end, timer::counter());
    match &result {
        Ok(()) => println!(
            "[pi-loop] TX=1 RX=1 bytes={} DMA stopped scratch zero={}",
            PACKET, BYTES
        ),
        Err(reason) => println!("[pi-loop] failed: {:?}", reason),
    }
    syscall::sys_exit(u64::from(result.is_err()))
}
