//! Physical Pi 4B selftest. Only the MDIO command register is writable here.
const MDIO: usize = 0xe14;
const RDMA: usize = 0x3044;
const TDMA: usize = 0x5044;
const BUSY: u32 = 1 << 29;
const FAILED: u32 = 1 << 28;
const READ_PHY_1: u32 = (2 << 26) | (1 << 21);
const POLLS: usize = 100_000;

trait Bus {
    fn read(&mut self, offset: usize) -> u32;
    fn command(&mut self, value: u32);
}

#[derive(Debug, Eq, PartialEq)]
enum Failure {
    Revision,
    DmaEnabled,
    Timeout,
    ReadFailed,
    UnknownPhy,
    InvalidControl,
    InvalidStatus,
    NoCarrier,
    Negotiating,
}

fn idle(bus: &mut impl Bus) -> Result<u32, Failure> {
    for _ in 0..POLLS {
        let value = bus.read(MDIO);
        if value & BUSY == 0 {
            return Ok(value);
        }
        core::hint::spin_loop();
    }
    Err(Failure::Timeout)
}

fn phy(bus: &mut impl Bus, reg: u8) -> Result<u16, Failure> {
    idle(bus)?;
    let cmd = READ_PHY_1 | (u32::from(reg) << 16);
    bus.command(cmd);
    if bus.read(MDIO) >> 16 != cmd >> 16 {
        return Err(Failure::ReadFailed);
    }
    bus.command(cmd | BUSY);
    let result = idle(bus)?;
    if result & FAILED != 0 || result & 0x0fff_0000 != cmd {
        return Err(Failure::ReadFailed);
    }
    Ok(result as u16)
}

fn dma_off(bus: &mut impl Bus) -> Result<(), Failure> {
    if (bus.read(RDMA) | bus.read(TDMA)) & 1 != 0 {
        Err(Failure::DmaEnabled)
    } else {
        Ok(())
    }
}

fn probe(bus: &mut impl Bus, rev: u32) -> Result<u32, Failure> {
    if !matches!((rev >> 24) & 15, 6 | 7) {
        return Err(Failure::Revision);
    }
    dma_off(bus)?;
    let id = (u32::from(phy(bus, 2)?) << 16) | u32::from(phy(bus, 3)?);
    if id & !15 != 0x600d84a0 {
        return Err(Failure::UnknownPhy);
    }
    // Require autonegotiation without reset, loopback, power-down, isolation or restart.
    if phy(bus, 0)? & 0xde00 != 0x1000 {
        return Err(Failure::InvalidControl);
    }
    // Link is latched low. Discard the first sample's link bit, retain fault checks.
    let mut status = 0;
    for _ in 0..2 {
        status = phy(bus, 1)?;
        if status & 0x1a != 8 {
            return Err(Failure::InvalidStatus);
        }
    }
    dma_off(bus)?;
    if status & 4 == 0 {
        Err(Failure::NoCarrier)
    } else if status & 0x20 == 0 {
        Err(Failure::Negotiating)
    } else {
        Ok(id)
    }
}

#[cfg(not(test))]
pub(crate) fn check_link(rev: u32) {
    use core::arch::asm;
    const GENET: usize = 0xfd58_0000;
    struct Mmio;
    impl Bus for Mmio {
        fn read(&mut self, offset: usize) -> u32 {
            unsafe { ((GENET + offset) as *const u32).read_volatile() }
        }
        fn command(&mut self, value: u32) {
            unsafe {
                ((GENET + MDIO) as *mut u32).write_volatile(value);
                asm!("dsb sy", options(nostack));
            }
        }
    }
    assert_eq!(crate::smp::cpu_id(), 0);
    crate::println!("[pi] GENET SYS_REV_CTRL={:#010x} (MDIO probe)", rev);
    let id = match probe(&mut Mmio, rev) {
        Ok(id) => id,
        Err(reason) => {
            crate::println!("[pi] GENET link check failed: {:?}", reason);
            crate::syscall::sys_exit(1);
        }
    };
    crate::println!(
        "[pi] PHY={:#010x} carrier negotiated, DMA enable bits clear",
        id
    );
}

#[cfg(test)]
#[path = "genet_tests.rs"]
mod tests;
