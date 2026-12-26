//! Bounded read-only DS3231 sampling through the BCM2711 BSC register interface.

pub trait Controller {
    fn read(&mut self, offset: usize) -> u32;
    fn write(&mut self, offset: usize, value: u32);
}

const CONTROL: usize = 0;
const STATUS: usize = 4;
const LENGTH: usize = 8;
const ADDRESS: usize = 12;
const FIFO: usize = 16;
const DIVIDER: usize = 20;
const DELAY: usize = 24;
const STRETCH_TIMEOUT: usize = 28;

const ENABLE: u32 = 1 << 15;
const START: u32 = 1 << 7;
const CLEAR: u32 = 1 << 4;
const READ: u32 = 1;
const ERROR: u32 = (1 << 9) | (1 << 8);
const RX_DATA: u32 = 1 << 5;
const DONE: u32 = 1 << 1;
const ACTIVE: u32 = 1;
const POLLS: usize = 250_000;
const SNAPSHOT: usize = 16;

fn transfer(bus: &mut impl Controller, data: &mut [u8]) -> Option<()> {
    bus.write(CONTROL, ENABLE | CLEAR);
    bus.write(STATUS, DONE | ERROR);
    if data.is_empty() {
        bus.write(LENGTH, 1);
        bus.write(FIFO, 0); // Set only the register pointer.
        bus.write(CONTROL, ENABLE | START);
    } else {
        bus.write(LENGTH, data.len() as u32);
        bus.write(CONTROL, ENABLE | START | READ);
    }
    let mut count = 0;
    for _ in 0..POLLS {
        let status = bus.read(STATUS);
        if status & ERROR != 0 {
            return None;
        }
        if status & RX_DATA != 0 {
            let dst = data.get_mut(count)?;
            *dst = bus.read(FIFO) as u8;
            count += 1;
        } else if status & (ACTIVE | DONE) == DONE {
            return (count == data.len()).then_some(());
        }
    }
    None
}

pub fn sample(bus: &mut impl Controller, last: u64) -> Option<u64> {
    if bus.read(STATUS) & ACTIVE != 0 {
        return None;
    }
    bus.write(CONTROL, CLEAR);
    bus.write(DIVIDER, 6000);
    bus.write(DELAY, (375 << 16) | 1500);
    bus.write(STRETCH_TIMEOUT, 64);
    bus.write(ADDRESS, 0x68);
    let mut snapshot = [0; SNAPSHOT];
    let result = transfer(bus, &mut []).and_then(|_| transfer(bus, &mut snapshot));
    bus.write(CONTROL, CLEAR);
    bus.write(STATUS, DONE | ERROR);
    result?;
    decode(snapshot).filter(|t| *t >= last)
}

fn bcd(byte: u8, min: u8, max: u8) -> Option<u8> {
    let ones = byte & 15;
    let tens = byte >> 4;
    let n = tens * 10 + ones;
    (ones < 10 && tens < 10 && (min..=max).contains(&n)).then_some(n)
}

fn decode(r: [u8; SNAPSHOT]) -> Option<u64> {
    // Reject disabled battery operation, oscillator stop, reserved bits and unknown century.
    if r[14] & 0x80 != 0 || r[15] & 0xf0 != 0 || r[2] & 0x80 != 0 || r[5] & 0xe0 != 0 {
        return None;
    }
    let sec = bcd(r[0], 0, 59)?;
    let min = bcd(r[1], 0, 59)?;
    let hour = if r[2] & 0x40 == 0 {
        bcd(r[2], 0, 23)?
    } else {
        let h = bcd(r[2] & 0x1f, 1, 12)?;
        h % 12 + if r[2] & 0x20 != 0 { 12 } else { 0 }
    };
    let year = u64::from(bcd(r[6], 0, 99)?);
    let month = bcd(r[5], 1, 12)? as usize - 1;
    let mut months = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if year.is_multiple_of(4) {
        months[1] = 29;
    }
    let day = bcd(r[4], 1, months[month])?;
    let days = 10_957
        + year * 365
        + year.div_ceil(4)
        + months[..month].iter().copied().map(u64::from).sum::<u64>()
        + u64::from(day - 1);
    // Require the Sunday=1 convention. Unix day zero was Thursday.
    if u64::from(r[3]) != (days + 4) % 7 + 1 {
        return None;
    }
    Some(days * 86400 + u64::from(hour) * 3600 + u64::from(min) * 60 + u64::from(sec))
}

#[cfg(test)]
#[path = "ds3231/tests.rs"]
mod tests;
