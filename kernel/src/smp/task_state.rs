//! One atomic owner per logical endpoint. The generation survives session teardown.
use core::sync::atomic::{AtomicU64, Ordering};

pub const MAX: usize = 8;
pub const DENIED: u64 = u64::MAX - 1;
pub const BUSY: u64 = u64::MAX - 2;
pub const HEADER: usize = 12;
pub const PAGES: u8 = 3;
const MAX_CALLS: u32 = 1 << 24;
pub const MAX_EPOCH: u32 = 0x7fff_ffff;

pub struct Launch {
    pub cpu: usize,
    pub ticks: u16,
    pub caps: u32,
    pub calls: u32,
}

impl Launch {
    pub fn parse(bytes: &[u8], online: u32, grants: u32) -> Option<Self> {
        let header = bytes.get(..HEADER)?;
        let cpu = header[0] as usize;
        let ticks = u16::from_le_bytes([header[2], header[3]]);
        let caps = u32::from_le_bytes(header[4..8].try_into().ok()?);
        let calls = u32::from_le_bytes(header[8..12].try_into().ok()?);
        if header[1] != PAGES
            || !(1..=MAX_CALLS).contains(&calls)
            || !admitted(online, cpu)
            || !(1..=6000).contains(&ticks)
            || caps & !grants != 0
        {
            return None;
        }
        Some(Self {
            cpu,
            ticks,
            caps,
            calls,
        })
    }
}

fn admitted(mask: u32, cpu: usize) -> bool {
    cpu < 4 && mask & (1 << cpu) != 0
}

pub fn token(epoch: u32, slot: usize) -> u64 {
    assert!((1..=MAX_EPOCH).contains(&epoch) && slot < MAX);
    (u64::from(epoch) << 8) | slot as u64
}

pub fn index(id: u64) -> Option<usize> {
    let slot = (id & 255) as usize;
    ((1..=u64::from(MAX_EPOCH)).contains(&(id >> 8)) && slot < MAX).then_some(slot)
}

const MASK: u64 = 7;
const QUEUED: u64 = 1;
const OWNED: u64 = 2;
const DETACHING: u64 = 3;
const ENDED: u64 = 4;
const CANCEL: u64 = 1 << 7;

#[derive(Clone, Copy)]
pub struct View(u64);

impl View {
    pub fn id(self) -> u64 {
        self.0 >> 8
    }

    pub fn cpu(self) -> usize {
        ((self.0 >> 3) & 3) as usize
    }

    pub fn target(self) -> usize {
        ((self.0 >> 5) & 3) as usize
    }

    pub fn cancelled(self) -> bool {
        self.0 & CANCEL != 0
    }

    pub fn live(self) -> bool {
        matches!(self.0 & MASK, QUEUED | OWNED) && !self.cancelled()
    }

    pub fn ended(self) -> bool {
        self.0 & MASK == ENDED
    }

    pub fn phase(self) -> &'static str {
        match self.0 & MASK {
            QUEUED => "queued",
            OWNED if self.cancelled() => "cancelling",
            OWNED if self.cpu() != self.target() => "moving",
            OWNED => "runnable",
            DETACHING => "detaching",
            ENDED => "ended",
            _ => "free",
        }
    }
}

pub struct Owner(AtomicU64);

impl Owner {
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    pub fn view(&self) -> View {
        View(self.0.load(Ordering::Acquire))
    }

    pub fn publish(&self, id: u64, cpu: usize) {
        assert!(index(id).is_some() && cpu < 4);
        let owner = (cpu as u64) << 3;
        let target = (cpu as u64) << 5;
        let prior = self.view();
        assert!(
            prior.0 == 0
                || (prior.0 & MASK == DETACHING
                    && prior.id() == id
                    && !prior.cancelled()
                    && prior.target() == cpu
                    && prior.cpu() != cpu)
        );
        self.0
            .compare_exchange(
                prior.0,
                (id << 8) | owner | target | QUEUED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .expect("publish detached task");
    }

    pub fn take(&self, cpu: usize) -> Option<View> {
        let current = self.view();
        if current.0 & MASK != QUEUED || current.cpu() != cpu {
            return None;
        }
        let owned = (current.0 & !MASK) | OWNED;
        self.0
            .compare_exchange(current.0, owned, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| View(owned))
    }

    pub fn request(&self, id: u64, online: u32, target: Option<usize>) -> bool {
        self.0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                let current = View(v);
                if current.id() != id || !current.live() {
                    return None;
                }
                match target {
                    None => Some(v | CANCEL),
                    Some(to)
                        if v & MASK == OWNED
                            && admitted(online, to)
                            && current.cpu() != to
                            && current.cpu() == current.target() =>
                    {
                        Some((v & !(3 << 5)) | ((to as u64) << 5))
                    }
                    _ => None,
                }
            })
            .is_ok()
    }

    pub fn detach(&self, cpu: usize) -> View {
        let prior = self
            .0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                (v & MASK == OWNED && View(v).cpu() == cpu).then_some((v & !MASK) | DETACHING)
            })
            .expect("task owner");
        View(prior)
    }

    pub fn finish(&self, prior: View) {
        let state = prior.0 & !MASK;
        self.0
            .compare_exchange(
                state | DETACHING,
                state | ENDED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .expect("retire detached task");
    }

    pub fn forget(&self) {
        self.0.store(0, Ordering::Release);
    }
}

const PRESENT: u64 = 1 << 32;

// Tag the CAS itself so a delayed send cannot enter a reallocated inbox.
fn empty(id: u64) -> u64 {
    (id >> 8) << 33
}

pub struct Endpoint {
    peer: AtomicU64,
    word: AtomicU64,
}

impl Endpoint {
    pub const fn new() -> Self {
        Self {
            peer: AtomicU64::new(0),
            word: AtomicU64::new(0),
        }
    }

    pub fn open(&self, id: u64) {
        self.peer.store(0, Ordering::Release);
        self.word.store(empty(id), Ordering::Release);
    }

    pub fn close(&self) {
        self.word.store(0, Ordering::Release);
    }

    pub fn peer(&self) -> u64 {
        self.peer.load(Ordering::Acquire)
    }

    pub fn bind(&self, peer: u64) {
        self.peer.store(peer, Ordering::Release);
    }

    pub fn send(&self, id: u64, to: &Self, peer: u64, value: u64) -> u64 {
        if peer == 0 || self.peer() != peer || to.peer() != id || value > u32::MAX as u64 {
            return DENIED;
        }
        match to.word.compare_exchange(
            empty(peer),
            empty(peer) | PRESENT | value,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => 0,
            Err(v) if v >> 33 == peer >> 8 => BUSY,
            Err(_) => DENIED,
        }
    }

    pub fn receive(&self, id: u64, peer: u64) -> u64 {
        if peer == 0 || self.peer() != peer {
            return DENIED;
        }
        let word = self.word.swap(empty(id), Ordering::AcqRel);
        if word & PRESENT == 0 {
            BUSY
        } else {
            word & u32::MAX as u64
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_header_is_bounded_and_subset_of_active_grants() {
        let good = [2, 3, 112, 23, 12, 0, 0, 0, 0, 0, 0, 1];
        let Launch {
            cpu,
            ticks,
            caps,
            calls,
        } = Launch::parse(&good, 5, 14).unwrap();
        assert_eq!((cpu, ticks, caps, calls), (2, 6000, 12, MAX_CALLS));
        for n in 0..HEADER {
            assert!(Launch::parse(&good[..n], 5, 14).is_none());
        }
        for (i, v) in [
            (0, 1),
            (0, 4),
            (0, 255),
            (1, 2),
            (1, 4),
            (2, 113),
            (4, 15),
            (7, 128),
            (8, 1),
            (11, 0),
        ] {
            let mut bad = good;
            bad[i] = v;
            assert!(Launch::parse(&bad, 5, 14).is_none());
        }
        assert!(Launch::parse(&[0; 8], 1, 14).is_none());
        assert!(Launch::parse(&good, 5, 8).is_none());
    }

    #[test]
    fn task_limits_do_not_depend_on_private_payload() {
        let mut bytes = [0xff; HEADER + 12];
        bytes[..HEADER].copy_from_slice(&[0, 3, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0]);
        let launch = Launch::parse(&bytes, 1, 0).unwrap();
        assert_eq!((launch.calls, launch.ticks, launch.caps), (1, 1, 0));
        bytes[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(Launch::parse(&bytes, 1, 0).is_none());
    }

    #[test]
    fn only_one_owner_can_accept_each_handoff() {
        let slot = Owner::new();
        let id = token(1, 7);
        assert_eq!(index(id), Some(7));
        for bad in [7, 264, u64::MAX] {
            assert_eq!(index(bad), None);
        }
        slot.publish(id, 2);
        assert!(slot.take(1).is_none());
        for cpu in [2, 0, 1, 3, 2] {
            assert_eq!(slot.take(cpu).unwrap().id(), id);
            assert!(slot.take(cpu).is_none());
            assert_eq!(slot.view().phase(), "runnable");
            assert!(!slot.request(id, 15, Some(cpu)));
            assert!(!slot.request(id, 1, Some(3)));
            let to = match cpu {
                2 => 0,
                0 => 1,
                1 => 3,
                _ => 2,
            };
            assert!(slot.request(id, 15, Some(to)));
            assert!(!slot.request(id, 15, Some((to + 1) % 4)));
            let held = slot.detach(cpu);
            assert!(!held.cancelled());
            assert_eq!(held.target(), to);
            assert!(slot.take(to).is_none());
            assert!(!slot.request(id, 15, None));
            slot.publish(id, to);
        }
    }

    #[test]
    fn cancellation_precedes_transfer_and_stale_commands_cannot_follow_reuse() {
        let slot = Owner::new();
        let id = token(1, 0);
        slot.publish(id, 0);
        slot.take(0).unwrap();
        assert!(slot.request(id, 15, Some(3)));
        assert!(slot.request(id, 15, None));
        let held = slot.detach(0);
        assert!(held.cancelled());
        slot.finish(held);
        assert!(slot.view().ended());
        assert!(slot.take(3).is_none());
        slot.forget();
        let next = token(MAX_EPOCH, 0);
        slot.publish(next, 0);
        assert!(!slot.request(id, 15, None));
        assert!(slot.request(next, 15, None));
        assert!(slot.take(0).unwrap().cancelled());
    }

    #[test]
    fn endpoints_bind_both_directions_and_survive_sender_exit_only_until_drained() {
        let (a, b) = (Endpoint::new(), Endpoint::new());
        let (x, y) = (token(1, 0), token(2, 1));
        a.open(x);
        b.open(y);
        a.bind(y);
        assert_eq!(a.send(x, &b, y, 1), DENIED);
        b.bind(x);
        assert_eq!(a.send(x, &b, y, PRESENT), DENIED);
        assert_eq!(a.send(x, &b, x, 8), DENIED);
        assert_eq!(a.send(x, &b, y, u32::MAX as u64), 0);
        assert_eq!(a.send(x, &b, y, 1), BUSY);
        a.close();
        assert_eq!(b.receive(y, y), DENIED);
        assert_eq!(b.receive(y, x), u32::MAX as u64);
        assert_eq!(b.receive(y, x), BUSY);
        assert_eq!(b.send(y, &a, x, 1), DENIED);
        a.open(token(MAX_EPOCH, 0));
        a.bind(y);
        assert_eq!(b.send(y, &a, x, 1), DENIED);
        assert_eq!(a.receive(token(MAX_EPOCH, 0), y), BUSY);
    }
}
