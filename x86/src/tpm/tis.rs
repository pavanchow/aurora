//! Q35 TPM TIS FIFO at identity-mapped, uncached locality zero. One CPU only.

use core::ptr::{read_volatile, write_volatile};

const BASE: usize = 0xfed4_0000;
const ACCESS: usize = BASE;
const STATUS: usize = BASE + 0x18;
const FIFO: usize = BASE + 0x24;
const ACTIVE: u8 = 0x20;
const REQUEST: u8 = 2;
const VALID: u8 = 0x80;
const READY: u8 = 0x40;
const GO: u8 = 0x20;
const DATA: u8 = 0x10;
const EXPECT: u8 = 8;

fn read(reg: usize) -> u8 {
    unsafe { read_volatile(reg as *const u8) }
}

fn write(reg: usize, value: u8) {
    unsafe { write_volatile(reg as *mut u8, value) }
}

struct Budget(u32);

impl Budget {
    fn wait(&mut self, mut condition: impl FnMut() -> bool) -> Option<()> {
        while self.0 > 0 {
            self.0 -= 1;
            if condition() {
                return Some(());
            }
            core::hint::spin_loop();
        }
        None
    }

    fn burst(&mut self, flags: u8) -> Option<usize> {
        let mut n = 0;
        self.wait(|| {
            let status = unsafe { read_volatile(STATUS as *const u32) };
            n = ((status >> 8) & 0xffff) as usize;
            status != u32::MAX && status as u8 & flags == flags && n > 0
        })?;
        Some(n)
    }

    fn receive(&mut self, mut dst: &mut [u8]) -> Option<()> {
        while !dst.is_empty() {
            let n = self.burst(VALID | DATA)?.min(dst.len());
            for b in &mut dst[..n] {
                *b = read(FIFO);
            }
            dst = &mut dst[n..];
        }
        Some(())
    }

    fn transfer(&mut self, mut request: &[u8], response: &mut [u8]) -> Option<usize> {
        write(STATUS, READY);
        let mut flags = READY;
        while !request.is_empty() {
            let n = self.burst(flags)?.min(request.len());
            for b in &request[..n] {
                write(FIFO, *b);
            }
            request = &request[n..];
            flags = VALID | EXPECT;
        }
        self.wait(|| read(STATUS) & (VALID | EXPECT) == VALID)?;
        write(STATUS, GO);

        self.receive(response.get_mut(..10)?)?;
        let len = u32::from_be_bytes(response[2..6].try_into().ok()?) as usize;
        self.receive(response.get_mut(10..len)?)?;
        self.wait(|| read(STATUS) & (VALID | DATA) == VALID)?;
        Some(len)
    }
}

pub(super) fn exchange(request: &[u8], response: &mut [u8]) -> Option<usize> {
    let mut budget = Budget(500_000);
    let access = read(ACCESS);
    if access == 0xff || access & VALID == 0 {
        return None;
    }
    write(ACCESS, REQUEST);
    let result = budget
        .wait(|| read(ACCESS) & (VALID | ACTIVE | REQUEST) == VALID | ACTIVE)
        .and_then(|()| {
            let len = budget.transfer(request, response);
            write(STATUS, READY);
            len
        });
    write(ACCESS, ACTIVE);
    result
}

#[cfg(test)]
mod tests {
    #[test]
    fn waits_share_one_budget() {
        let mut b = super::Budget(3);
        let mut calls = 0;
        b.wait(|| true).unwrap();
        let exhausted = b.wait(|| {
            calls += 1;
            false
        });
        assert!(exhausted.is_none());
        assert_eq!(calls, 2);
        assert!(b.wait(|| true).is_none());
    }
}
