//! Single-use GENETv5 local loopback for an unplugged board. No caller-supplied packets.
use super::{sample, Bus, Failure, RDMA, TDMA};
use core::sync::atomic::{AtomicU8, Ordering};

#[cfg(not(test))]
#[path = "genet_loop/board.rs"]
mod board;
#[cfg(not(test))]
pub(crate) use board::{on_wipe, run};

const COMMAND: usize = 0x808;
const LOOP: u32 = (1 << 15) | (2 << 2);
const RING: u32 = 1 << 16;
const ENGINE: u32 = 1 | (RING << 1);
const RX: usize = 0x2000;
const TX: usize = 0x4000;
const RX_QUEUE: usize = 0x3000;
const TX_QUEUE: usize = 0x5000;
const SLOTS: usize = 64;
const BUFFER: usize = 2048;
const BYTES: usize = (SLOTS + 1) * BUFFER;
const PACKET: usize = 60;
const DEST: &[u8; 6] = b"\x02AUROR";
const TX_FLAGS: u32 = (3 << 13) | (0x3f << 7) | (1 << 6);
const RX_POST: u32 = ((BUFFER as u32) << 16) | (1 << 15);
const POLLS: usize = 5000;

#[derive(Debug, PartialEq, Eq)]
enum Error {
    Layout,
    Unavailable,
    Carrier,
    Phy(Failure),
    Readback,
    Clock,
    Progress,
    Completion,
    Frame,
    Stop,
    Scrub,
}

trait Port: Bus {
    fn write(&mut self, reg: usize, value: u32);
    fn delay_us(&mut self, us: u32) -> bool;
    fn zero(&mut self);
    fn stage(&mut self, frame: &[u8; PACKET]);
    fn publish(&mut self);
    fn invalidate(&mut self);
    fn byte(&self, offset: usize) -> u8;
}

fn checked(bus: &mut impl Port, reg: usize, value: u32) -> Result<(), Error> {
    bus.write(reg, value);
    if bus.read(reg) != value {
        return Err(Error::Readback);
    }
    Ok(())
}

fn idle(bus: &mut impl Port) -> bool {
    bus.read(COMMAND) & 3 == 0
        && [RDMA, TDMA].into_iter().all(|ctrl| {
            let status = bus.read(ctrl + 4);
            bus.read(ctrl) == 0 && status != u32::MAX && status & ENGINE == ENGINE
        })
}

fn acknowledged(bus: &mut impl Port, ctrl: usize, enabled: bool) -> bool {
    let command = if enabled { ENGINE } else { 0 };
    let expected = ENGINE ^ command;
    for _ in 0..POLLS {
        let status = bus.read(ctrl + 4);
        if status != u32::MAX && status & ENGINE == expected && bus.read(ctrl) == command {
            return true;
        }
        if !bus.delay_us(1) {
            break;
        }
    }
    false
}

fn disconnected(bus: &mut impl Port, rev: u32) -> Result<(), Error> {
    let (_, [first, second]) = sample(bus, rev).map_err(Error::Phy)?;
    if (first | second) & 4 != 0 {
        return Err(Error::Carrier);
    }
    if !idle(bus) {
        return Err(Error::Unavailable);
    }
    Ok(())
}

const UNKNOWN: u8 = 0;
const SAFE: u8 = 1;
const OWNED: u8 = 2;
const BLOCKED: u8 = 3;

struct Lease(AtomicU8);

impl Lease {
    const fn new() -> Self {
        Self(AtomicU8::new(UNKNOWN))
    }

    // An interrupted stop cannot grant permission to scrub.
    fn stop(&self, bus: &mut impl Port) -> bool {
        match self.0.swap(BLOCKED, Ordering::AcqRel) {
            SAFE => {}
            OWNED => {
                bus.write(COMMAND, LOOP);
                let mac = bus.delay_us(1000) && bus.read(COMMAND) & 3 == 0;
                bus.write(TDMA, 0);
                let tx = acknowledged(bus, TDMA, false);
                let drained = bus.delay_us(10_000);
                bus.write(RDMA, 0);
                let rx = acknowledged(bus, RDMA, false);
                if !(mac && tx && drained && rx) {
                    return false;
                }
            }
            _ => return false,
        }
        if !idle(bus) {
            return false;
        }
        self.0.store(SAFE, Ordering::Release);
        true
    }
}

fn packet(stamp: u64) -> [u8; PACKET] {
    let mut frame = [0xa5; PACKET];
    frame[..6].copy_from_slice(DEST);
    frame[6..12].copy_from_slice(b"\x02PROBE");
    frame[12..14].copy_from_slice(&0x88b5u16.to_be_bytes());
    frame[14..22].copy_from_slice(&stamp.to_be_bytes());
    frame
}

fn program_mac(bus: &mut impl Port) -> Result<(), Error> {
    for bank in [0x200, 0x240] {
        bus.write(bank + 0x10, u32::MAX);
        bus.write(bank + 8, u32::MAX);
    }
    for (address, value, us) in [
        (8, 2, 10),
        (8, 0, 10),
        (COMMAND, LOOP | (1 << 13), 2),
        (COMMAND, LOOP, 2),
        (0xb34, 1, 10),
        (0xb34, 0, 10),
    ] {
        bus.write(address, value);
        if !bus.delay_us(us) {
            return Err(Error::Clock);
        }
    }
    for (address, value) in [
        (COMMAND, LOOP),
        (0x300, 0),
        (0x600, 0),
        (0x3b4, 1),
        (0x814, 1536),
        (0x80c, u32::from_be_bytes(DEST[..4].try_into().unwrap())),
        (
            0x810,
            u16::from_be_bytes(DEST[4..].try_into().unwrap()) as u32,
        ),
        (
            0xe54,
            u16::from_be_bytes(DEST[..2].try_into().unwrap()) as u32,
        ),
        (0xe58, u32::from_be_bytes(DEST[2..].try_into().unwrap())),
        (0xe50, 1 << 16),
    ] {
        checked(bus, address, value)?;
    }
    Ok(())
}

fn queue(bus: &mut impl Port, q: usize, ctrl: usize, flow: u32) -> Result<(), Error> {
    for (offset, value) in [
        (0, 0),
        (4, 0),
        (0xc, 0),
        (0x10, ((SLOTS as u32) << 16) | BUFFER as u32),
        (0x14, 0),
        (0x18, 0),
        (0x1c, (SLOTS as u32) * 3 - 1),
        (0x20, 0),
        (0x24, 1),
        (0x28, flow),
        (0x2c, 0),
        (0x30, 0),
    ] {
        checked(bus, q + offset, value)?;
    }
    checked(bus, ctrl + 8, 8)?;
    checked(bus, ctrl - 4, RING)?;
    // Require a fresh hardware index rather than guessing which slot it denotes.
    if bus.read(q + 8) != 0 {
        return Err(Error::Progress);
    }
    Ok(())
}

fn descriptors(bus: &mut impl Port, base: u32, clear: bool) -> Result<(), Error> {
    for i in 0..SLOTS {
        let rx = RX + i * 12;
        let tx = TX + i * 12;
        let address = base + (i * BUFFER) as u32;
        let send = !clear && i == 0;
        checked(bus, rx + 4, if clear { 0 } else { address })?;
        checked(bus, rx + 8, 0)?;
        checked(bus, rx, if clear { 0 } else { RX_POST })?;
        checked(
            bus,
            tx + 4,
            if send {
                base + (SLOTS * BUFFER) as u32
            } else {
                0
            },
        )?;
        checked(bus, tx + 8, 0)?;
        checked(
            bus,
            tx,
            if send {
                ((PACKET as u32) << 16) | TX_FLAGS
            } else {
                0
            },
        )?;
    }
    Ok(())
}

fn transfer(bus: &mut impl Port, rev: u32, base: u32) -> Result<(), Error> {
    program_mac(bus)?;
    queue(bus, RX_QUEUE, RDMA, (5 << 16) | 16)?;
    queue(bus, TX_QUEUE, TDMA, 0)?;
    descriptors(bus, base, false)?;
    disconnected(bus, rev)?;
    for ctrl in [RDMA, TDMA] {
        bus.write(ctrl, ENGINE);
        if !acknowledged(bus, ctrl, true) {
            return Err(Error::Progress);
        }
    }
    checked(bus, COMMAND, LOOP | 3)?;
    if bus.read(RX_QUEUE + 8) != 0 || bus.read(TX_QUEUE + 8) != 0 {
        return Err(Error::Progress);
    }
    checked(bus, TX_QUEUE + 0xc, 1)?;
    for _ in 0..POLLS {
        let sent = bus.read(TX_QUEUE + 8) & 0xffff;
        let received = bus.read(RX_QUEUE + 8);
        if sent == 1 && received == 1 {
            return Ok(());
        }
        if sent > 1 || received > 1 || !bus.delay_us(1) {
            break;
        }
    }
    Err(Error::Progress)
}

fn receive(bus: &mut impl Port, base: u32, frame: &[u8; PACKET]) -> Result<(), Error> {
    let status = bus.read(RX);
    if bus.read(RX_QUEUE + 8) != 1
        || bus.read(TX_QUEUE + 8) & 0xffff != 1
        || bus.read(RX + 4) != base
        || bus.read(RX + 8) != 0
        || bus.read(TX + 4) != base + (SLOTS * BUFFER) as u32
        || bus.read(TX + 8) != 0
        || status >> 16 != PACKET as u32
        || status & 0xffff != 0x6000
    {
        return Err(Error::Completion);
    }
    bus.invalidate();
    if frame.iter().enumerate().any(|(i, b)| bus.byte(i) != *b) {
        return Err(Error::Frame);
    }
    Ok(())
}

fn exercise(
    lease: &Lease,
    bus: &mut impl Port,
    start: usize,
    end: usize,
    stamp: u64,
) -> Result<(), Error> {
    if start == 0
        || !start.is_multiple_of(64)
        || end > (1 << 30)
        || end.checked_sub(start).is_none_or(|size| size < BYTES)
    {
        return Err(Error::Layout);
    }
    let rev = bus.read(0);
    if !matches!(rev >> 24, 6 | 7) || !idle(bus) {
        return Err(Error::Unavailable);
    }
    lease
        .0
        .compare_exchange(UNKNOWN, SAFE, Ordering::AcqRel, Ordering::Acquire)
        .map_err(|_| Error::Unavailable)?;
    disconnected(bus, rev)?;
    let frame = packet(stamp);
    bus.zero();
    bus.stage(&frame);
    bus.publish();
    lease.0.store(OWNED, Ordering::Release);
    let completion = transfer(bus, rev, start as u32);
    if !lease.stop(bus) {
        return Err(Error::Stop);
    }
    let result = completion.and_then(|_| receive(bus, start as u32, &frame));
    let cleared = descriptors(bus, start as u32, true);
    bus.zero();
    bus.publish();
    if (0..BYTES).any(|i| bus.byte(i) != 0) {
        return Err(Error::Scrub);
    }
    cleared.and(result)
}

#[cfg(test)]
#[path = "genet_loop/tests.rs"]
mod tests;
