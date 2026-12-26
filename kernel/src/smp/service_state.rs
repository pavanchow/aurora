//! Two independent single-entry lanes per task. Only the task writes ticket counters.
use super::task_state::{index, BUSY, DENIED};
use crate::native_task;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

pub const CLOCK: u64 = 16;
pub const SUM: u64 = 17;
const POLL: u64 = 18;
pub const CANCEL: u64 = 19;
const READY: u64 = 1 << 63;
const ISSUED: u64 = 1 << 31;
const MAX_SEQUENCE: u32 = 0x7fff;

// Bit 63 distinguishes a full-width reply from a request (issue bit, sequence, argument).
fn idle(id: u64) -> u64 {
    (id >> 8) << 32
}

struct Lane {
    word: AtomicU64,
    sequence: AtomicU32,
}

impl Lane {
    const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
            sequence: AtomicU32::new(0),
        }
    }

    fn replace(&self, old: u64, new: u64) -> bool {
        self.word
            .compare_exchange(old, new, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    fn submit(&self, id: u64, sequence: u32, kind: usize, arg: u64) -> u64 {
        let old = self.word.load(Ordering::Acquire);
        if old != idle(id) {
            return if (old & !READY) >> 32 == id >> 8 {
                BUSY
            } else {
                DENIED
            };
        }
        if sequence > MAX_SEQUENCE || !self.replace(old, old | (u64::from(sequence) << 16) | arg) {
            return DENIED;
        }
        self.sequence.store(sequence, Ordering::Release);
        (id << 16) | (u64::from(sequence) << 1) | kind as u64
    }

    fn collect(&self, id: u64, ticket: u64, cancel: bool) -> u64 {
        let sequence = (ticket & 0xffff) >> 1;
        if ticket >> 16 != id
            || sequence == 0
            || sequence != u64::from(self.sequence.load(Ordering::Acquire))
        {
            return DENIED;
        }
        // The owner can advance queued -> issued -> ready while a caller cancels.
        for _ in 0..3 {
            let word = self.word.load(Ordering::Acquire);
            if (word & !READY) >> 32 != id >> 8 || word == idle(id) {
                return DENIED;
            }
            if !cancel && word & READY == 0 {
                return BUSY;
            }
            if self.replace(word, idle(id)) {
                return if cancel {
                    0
                } else {
                    word & u64::from(u32::MAX)
                };
            }
        }
        DENIED
    }

    fn claim(&self) -> Option<u64> {
        let word = self.word.load(Ordering::Acquire);
        if word & (READY | ISSUED) != 0 || word as u32 == 0 {
            return None;
        }
        self.replace(word, word | ISSUED).then_some(word | ISSUED)
    }

    fn complete(&self, claim: u64, result: Option<u32>) -> bool {
        let empty = claim & !u64::from(u32::MAX);
        self.replace(
            claim,
            result.map_or(empty, |v| empty | READY | u64::from(v)),
        )
    }
}

pub struct Mailbox {
    lanes: [Lane; 2],
}

impl Mailbox {
    pub const fn new() -> Self {
        Self {
            lanes: [const { Lane::new() }; 2],
        }
    }

    pub fn open(&self, id: u64, grants: [bool; 2]) {
        assert!(index(id).is_some());
        for (lane, allow) in self.lanes.iter().zip(grants) {
            lane.sequence.store(0, Ordering::Relaxed);
            lane.word
                .store(if allow { idle(id) } else { 0 }, Ordering::Release);
        }
    }

    pub fn revoke(&self, revoked: [bool; 2]) {
        for (lane, close) in self.lanes.iter().zip(revoked) {
            if close {
                lane.word.store(0, Ordering::Release);
            }
        }
    }

    pub fn clear(&self) {
        self.revoke([true; 2]);
        for lane in &self.lanes {
            lane.sequence.store(0, Ordering::Release);
        }
    }

    pub fn call(&self, id: u64, grants: [bool; 2], num: u64, arg: u64) -> u64 {
        let kind = match num {
            CLOCK if arg == 0 => 0,
            SUM if (1..=u64::from(u16::MAX)).contains(&arg) => 1,
            POLL | CANCEL => (arg & 1) as usize,
            _ => return DENIED,
        };
        if !grants[kind] || index(id).is_none() {
            return DENIED;
        }
        let lane = &self.lanes[kind];
        if matches!(num, POLL | CANCEL) {
            return lane.collect(id, arg, num == CANCEL);
        }
        let next = 1 + self.lanes[0]
            .sequence
            .load(Ordering::Acquire)
            .max(self.lanes[1].sequence.load(Ordering::Acquire));
        lane.submit(id, next, kind, arg)
    }

    pub fn issue(&self, grants: [bool; 2], clock: impl FnOnce() -> Option<u32>, hold_sum: bool) {
        if grants[0] {
            let rtc = &self.lanes[0];
            if let Some(claim) = rtc.claim() {
                rtc.complete(claim, clock());
            }
        }
        if grants[1] {
            let sum = &self.lanes[1];
            if let Some(claim) = sum.claim() {
                if !hold_sum {
                    let result = native_task::triangular_sum(claim & u64::from(u16::MAX));
                    sum.complete(claim, Some(result as u32));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::task_state::{token, MAX_EPOCH};
    use super::*;

    const BOTH: [bool; 2] = [true; 2];
    const TIME: [bool; 2] = [true, false];
    const COMPUTE: [bool; 2] = [false, true];

    #[test]
    fn signed_grants_and_current_grants_are_both_required() {
        let id = token(1, 3);
        for signed in [TIME, COMPUTE, BOTH, [false; 2]] {
            for current in [TIME, COMPUTE, BOTH, [false; 2]] {
                let queue = Mailbox::new();
                queue.open(id, signed);
                let clock = queue.call(id, current, CLOCK, 0);
                let sum = queue.call(id, current, SUM, 100);
                assert_eq!(clock != DENIED, signed[0] && current[0]);
                assert_eq!(sum != DENIED, signed[1] && current[1]);
                queue.issue(
                    current,
                    || {
                        assert!(signed[0] && current[0]);
                        Some(1234)
                    },
                    false,
                );
                for (ticket, result, missing) in [(clock, 1234, COMPUTE), (sum, 5050, TIME)] {
                    assert_eq!(queue.call(id, missing, POLL, ticket), DENIED);
                    assert_eq!(queue.call(id, missing, CANCEL, ticket), DENIED);
                    if ticket != DENIED {
                        assert_eq!(queue.call(id, current, POLL, ticket), result);
                    }
                }
            }
        }
    }

    #[test]
    fn lanes_are_bounded_independent_and_consume_exactly_once() {
        let queue = Mailbox::new();
        let id = token(MAX_EPOCH, 7);
        queue.open(id, BOTH);
        for (num, arg) in [
            (15, 1),
            (CLOCK, 1),
            (SUM, 0),
            (SUM, 65536),
            (SUM, u64::MAX),
            (20, 0),
        ] {
            assert_eq!(queue.call(id, BOTH, num, arg), DENIED);
        }
        let rtc = queue.call(id, BOTH, CLOCK, 0);
        let sum = queue.call(id, BOTH, SUM, 65535);
        assert_eq!(queue.call(id, BOTH, CLOCK, 0), BUSY);
        assert_eq!(queue.call(id, BOTH, SUM, 1), BUSY);
        for ticket in [rtc, sum] {
            assert_eq!(queue.call(id, BOTH, POLL, ticket), BUSY);
            assert_eq!(queue.call(id, BOTH, CANCEL, ticket ^ 1), DENIED);
            assert_eq!(queue.call(id, BOTH, POLL, ticket ^ (1 << 16)), DENIED);
        }
        queue.issue(BOTH, || Some(u32::MAX), false);
        queue.issue(BOTH, || panic!("duplicate read"), false);
        for (ticket, result) in [(rtc, 4294967295), (sum, 2147450880)] {
            assert_eq!(queue.call(id, BOTH, POLL, ticket), result);
            assert_eq!(queue.call(id, BOTH, POLL, ticket), DENIED);
            assert_eq!(queue.call(id, BOTH, CANCEL, ticket), DENIED);
        }
        let ticket = queue.call(id, BOTH, CLOCK, 0);
        queue.issue(BOTH, || None, false);
        assert_eq!(queue.call(id, BOTH, POLL, ticket), DENIED);
    }

    #[test]
    fn revoke_discards_queued_issued_and_ready_work_even_after_regrant() {
        let queue = Mailbox::new();
        for phase in 0..3 {
            let id = token(phase + 1, 0);
            queue.open(id, BOTH);
            let sum = queue.call(id, BOTH, SUM, 12);
            if phase != 0 {
                queue.issue(BOTH, || unreachable!(), phase == 1);
            }
            queue.revoke(COMPUTE);
            assert_eq!(queue.call(id, BOTH, POLL, sum), DENIED);
            assert_eq!(queue.call(id, BOTH, SUM, 12), DENIED);
            let time = queue.call(id, BOTH, CLOCK, 0);
            queue.issue(BOTH, || Some(12), false);
            assert_eq!(queue.call(id, BOTH, POLL, time), 12);
            queue.clear();
        }
    }

    #[test]
    fn cancellation_and_reuse_reject_stale_submissions_and_late_completion() {
        let queue = Mailbox::new();
        let id = token(1, 2);
        queue.open(id, BOTH);
        let lane = &queue.lanes[1];
        let old = queue.call(id, BOTH, SUM, 7);
        let claim = lane.claim().unwrap();
        assert!(lane.claim().is_none());
        assert_eq!(queue.call(id, BOTH, CANCEL, old), 0);
        let retry = queue.call(id, BOTH, SUM, 7);
        let second = lane.claim().unwrap();
        assert_ne!(old, retry);
        assert!(!lane.complete(claim, Some(11)));
        assert!(lane.complete(second, Some(28)));
        assert_eq!(queue.call(id, BOTH, POLL, old), DENIED);
        assert_eq!(queue.call(id, BOTH, CANCEL, retry), 0);
        queue.clear();
        assert!(!lane.complete(claim, Some(1)));
        assert_eq!(queue.call(id, BOTH, SUM, 7), DENIED);
        let next = token(2, 2);
        queue.open(next, BOTH);
        assert_eq!(queue.call(id, BOTH, SUM, 7), DENIED);
        let ticket = queue.call(next, BOTH, SUM, 7);
        let current = lane.claim().unwrap();
        assert_ne!(ticket, old);
        assert!(!lane.complete(claim, Some(1)));
        assert_eq!(queue.call(next, BOTH, POLL, old), DENIED);
        assert!(lane.complete(current, Some(28)));
        assert_eq!(queue.call(next, BOTH, POLL, ticket), 28);
    }

    #[test]
    fn owner_cannot_publish_over_an_identical_resubmission_during_read() {
        use std::sync::Barrier;
        let queue = Mailbox::new();
        let id = token(1, 0);
        queue.open(id, TIME);
        let old = queue.call(id, TIME, CLOCK, 0);
        let sync = Barrier::new(2);
        let next = std::thread::scope(|scope| {
            scope.spawn(|| {
                queue.issue(
                    TIME,
                    || {
                        sync.wait();
                        sync.wait();
                        Some(111)
                    },
                    false,
                )
            });
            sync.wait();
            let cancelled = queue.call(id, TIME, CANCEL, old);
            let ticket = queue.call(id, TIME, CLOCK, 0);
            sync.wait();
            assert_eq!(cancelled, 0);
            ticket
        });
        assert_eq!(queue.call(id, TIME, POLL, next), BUSY);
        queue.issue(TIME, || Some(222), false);
        assert_eq!(queue.call(id, TIME, POLL, next), 222);
    }

    #[test]
    fn sequence_exhaustion_denies_instead_of_reusing_a_ticket() {
        let queue = Mailbox::new();
        let id = token(1, 0);
        queue.open(id, BOTH);
        for n in 1..=MAX_SEQUENCE {
            let ticket = queue.call(id, BOTH, CLOCK, 0);
            assert_eq!(ticket, (id << 16) | u64::from(n) << 1);
            assert_eq!(queue.call(id, BOTH, CANCEL, ticket), 0);
        }
        assert_eq!(queue.call(id, BOTH, SUM, 1), DENIED);
        assert_eq!(queue.call(id, BOTH, CLOCK, 0), DENIED);
        queue.issue(BOTH, || panic!("cancelled clock issued"), false);
    }
}
