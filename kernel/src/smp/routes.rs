//! Signed private image boundaries and directed single-word channels.
use core::sync::atomic::{AtomicU64, Ordering};
pub const MAX: usize = 16;
pub const DENIED: u64 = u64::MAX - 1;
const BUSY: u64 = u64::MAX - 2;
const PRESENT: u64 = 1 << 32;
const CLOSED: u64 = u64::MAX;

#[derive(Default, Clone, Copy)]
struct Entry {
    code: u16,
    data: u16,
    sends: u16,
    accepts: u16,
}

pub struct Routes {
    pub width: usize,
    pub count: usize,
    epoch: u32,
    entries: [Entry; MAX],
    lanes: [[AtomicU64; MAX]; MAX],
}

impl Routes {
    pub fn parse(epoch: u32, cpus: usize, len: usize, data: &[u8]) -> Option<Self> {
        let width = *data.first()? as usize;
        if epoch == 0 || !(1..=4).contains(&cpus) || !(1..=4).contains(&width) {
            return None;
        }
        let count = width * cpus;
        let mut entries = [Entry::default(); MAX];
        let mut pc = 0;
        let mut end = 1 + 8 * count;
        if data.len() < end {
            return None;
        }
        let word = |i: usize| u16::from_le_bytes([data[i], data[i + 1]]);
        for (i, e) in entries[..count].iter_mut().enumerate() {
            let at = 1 + 8 * i;
            *e = Entry {
                code: word(at),
                data: word(at + 2),
                sends: word(at + 4),
                accepts: word(at + 6),
            };
            let mask = u32::from(e.sends | e.accepts);
            if mask >> count != 0
                || mask & (1 << i) != 0
                || !e.code.is_multiple_of(4)
                || e.code as usize <= pc
                || (e.data as usize) < end
            {
                return None;
            }
            pc = e.code as usize;
            end = e.data as usize;
        }
        if pc != len || end != data.len() {
            return None;
        }
        for (i, src) in entries[..count].iter().enumerate() {
            for (j, dst) in entries[..count].iter().enumerate() {
                if (src.sends >> j) & 1 != (dst.accepts >> i) & 1 {
                    return None;
                }
            }
        }
        Some(Self {
            width,
            count,
            epoch,
            entries,
            lanes: [const { [const { AtomicU64::new(0) }; MAX] }; MAX],
        })
    }
    pub fn token(&self, id: usize) -> u64 {
        (u64::from(self.epoch) << 8) | id as u64
    }
    pub fn enabled(&self, id: usize) -> bool {
        let e = self.entries[id];
        e.sends | e.accepts != 0
    }
    pub fn image<'a>(&self, id: usize, code: &'a [u8], data: &'a [u8]) -> (&'a [u8], &'a [u8]) {
        let (pc, offset) = if id == 0 {
            (0, 1 + self.count * 8)
        } else {
            let prev = self.entries[id - 1];
            (prev.code as usize, prev.data as usize)
        };
        let e = self.entries[id];
        (&code[pc..e.code as usize], &data[offset..e.data as usize])
    }
    pub fn exchange(&self, caller: usize, peer: u64, send: Option<u64>) -> u64 {
        let other = (peer & 255) as usize;
        if caller >= self.count || other >= self.count || self.token(other) != peer {
            return DENIED;
        }
        let (from, to) = if send.is_some() {
            (caller, other)
        } else {
            (other, caller)
        };
        if self.entries[from].sends & (1 << to) == 0 {
            return DENIED;
        }
        let lane = &self.lanes[from][to];
        if let Some(v) = send {
            if v >= PRESENT {
                return DENIED;
            }
            return match lane.compare_exchange(0, PRESENT | v, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => 0,
                Err(CLOSED) => DENIED,
                Err(_) => BUSY,
            };
        }
        match lane.try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
            (v != 0 && v != CLOSED).then_some(0)
        }) {
            Ok(v) => v & (PRESENT - 1),
            Err(CLOSED) => DENIED,
            Err(_) => BUSY,
        }
    }
    pub fn retire(&self, id: usize) {
        // Accepted outbound words stay readable until their recipients retire.
        for row in &self.lanes[..self.count] {
            row[id].swap(CLOSED, Ordering::AcqRel);
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    const P: [u8; 19] = [1, 4, 0, 18, 0, 2, 0, 0, 0, 8, 0, 19, 0, 0, 0, 1, 0, 42, 43];
    #[test]
    fn exact_images_and_mutual_grants() {
        let r = Routes::parse(1, 2, 8, &P).unwrap();
        assert_eq!(r.width, 1);
        let code = b"abcdEFGH";
        assert_eq!(r.image(0, code, &P), (&code[..4], &P[17..18]));
        assert_eq!(r.image(1, code, &P), (&code[4..], &P[18..]));
        assert!(r.enabled(0) && r.enabled(1));
        for len in 0..P.len() {
            assert!(Routes::parse(1, 2, 8, &P[..len]).is_none());
        }
        for (i, v) in [
            (0, 0),
            (0, 5),
            (1, 3),
            (3, 16),
            (5, 3),
            (5, 4),
            (9, 4),
            (11, 18),
            (15, 0),
        ] {
            let mut bad = P;
            bad[i] = v;
            assert!(Routes::parse(1, 2, 8, &bad).is_none());
        }
    }
    #[test]
    fn generation_capacity_and_retirement() {
        let r = Routes::parse(7, 2, 8, &P).unwrap();
        let a = r.token(0);
        let b = r.token(1);
        for invalid in [a, b - 256, b + 256, b + 1, u64::MAX] {
            assert_eq!(r.exchange(0, invalid, Some(0)), DENIED);
        }
        assert_eq!(r.exchange(1, a, Some(0)), DENIED);
        assert_eq!(r.exchange(0, b, None), DENIED);
        assert_eq!(r.exchange(0, b, Some(PRESENT)), DENIED);
        for v in [0, PRESENT - 1] {
            assert_eq!(r.exchange(0, b, Some(v)), 0);
            assert_eq!(r.exchange(0, b, Some(7)), BUSY);
            assert_eq!(r.exchange(1, a, None), v);
            assert_eq!(r.exchange(1, a, None), BUSY);
        }
        r.retire(1);
        assert_eq!(r.exchange(0, b, Some(1)), DENIED);
        let fresh = Routes::parse(8, 2, 8, &P).unwrap();
        assert_eq!(fresh.exchange(0, b, Some(9)), DENIED);
        assert_eq!(fresh.exchange(1, fresh.token(0), None), BUSY);
    }
}
