//! Bounded sliding-window TCP data transfer. Times are monotonic ticks.

const SEGMENT_MAX: usize = 1400;
const FLIGHT_MAX: usize = SEGMENT_MAX * 4;
const RETRIES: u8 = 2;

#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    Wait,
    Send { seq: u32, len: usize },
    Timeout,
}

pub struct Sender {
    una: u32,
    outstanding: usize,
    window: usize,
    cwnd: usize,
    threshold: usize,
    credit: usize,
    persist: Option<u64>,
    sample: Option<u64>,
    sent: u64,
    retries: u8,
    second: u64,
    rto: u64,
    srtt: Option<u64>,
    variation: u64,
}

impl Sender {
    pub fn new(seq: u32, window: u16, ticks_per_second: u64) -> Self {
        let second = ticks_per_second.max(1);
        Self {
            una: seq,
            outstanding: 0,
            window: window as usize,
            cwnd: SEGMENT_MAX,
            threshold: FLIGHT_MAX,
            credit: 0,
            persist: None,
            sample: None,
            sent: 0,
            retries: 0,
            second,
            rto: second,
            srtt: None,
            variation: 0,
        }
    }

    pub fn next_seq(&self) -> u32 {
        self.una.wrapping_add(self.outstanding as u32)
    }

    pub fn offset(&self, seq: u32) -> usize {
        seq.wrapping_sub(self.una) as usize
    }

    /// Retain bytes from SND.UNA and enforce an absolute deadline across all polls.
    pub fn poll(&mut self, now: u64, remaining: usize) -> Action {
        if remaining == 0 {
            return Action::Wait;
        }
        if self.window == 0 {
            let last = *self.persist.get_or_insert(now);
            if now.wrapping_sub(last) < self.second.saturating_mul(2) {
                return Action::Wait;
            }
            // A lost window update cannot stall the stream until its deadline.
            self.persist = Some(now);
            self.sample = None;
            self.sent = now;
            self.outstanding = self.outstanding.max(1);
            return Action::Send {
                seq: self.una,
                len: 1,
            };
        }
        if self.outstanding > 0 && now.wrapping_sub(self.sent) >= self.rto {
            if self.retries == RETRIES {
                return Action::Timeout;
            }
            self.retries += 1;
            self.sample = None;
            self.threshold = (self.outstanding / 2).max(2 * SEGMENT_MAX);
            self.cwnd = SEGMENT_MAX;
            self.credit = 0;
            self.sent = now;
            self.rto = self
                .rto
                .saturating_mul(2)
                .min(self.second.saturating_mul(4));
            return Action::Send {
                seq: self.una,
                len: self.outstanding.min(self.window).min(SEGMENT_MAX),
            };
        }
        let limit = remaining.min(self.window).min(self.cwnd);
        let len = limit.saturating_sub(self.outstanding).min(SEGMENT_MAX);
        if len == 0 {
            return Action::Wait;
        }
        if self.outstanding == 0 {
            self.sent = now;
            self.sample = Some(now);
            self.retries = 0;
        }
        let seq = self.next_seq();
        self.outstanding += len;
        Action::Send { seq, len }
    }

    fn grow(&mut self, advance: usize) {
        if self.cwnd < self.threshold {
            self.cwnd += advance.min(SEGMENT_MAX);
        } else {
            self.credit += advance;
            if self.credit >= self.cwnd {
                self.credit -= self.cwnd;
                self.cwnd += SEGMENT_MAX;
            }
        }
        self.cwnd = self.cwnd.min(FLIGHT_MAX);
    }

    /// Returns newly acknowledged bytes, rejecting ACKs outside [SND.UNA, SND.NXT].
    pub fn acknowledge(&mut self, now: u64, ack: u32, window: u16) -> Option<usize> {
        let advance = ack.wrapping_sub(self.una) as usize;
        if advance > self.outstanding {
            return None;
        }
        self.window = window as usize;
        if window != 0 {
            self.persist = None;
        } else {
            self.persist.get_or_insert(now);
        }
        if advance != 0 {
            self.grow(advance);
            self.retries = 0;
            self.sent = now;
            self.una = ack;
            self.outstanding -= advance;
            // Sample once per flight and never after retransmission.
            if let Some(start) = self.sample.take() {
                let sample = now.wrapping_sub(start);
                let mean = match self.srtt {
                    None => {
                        self.variation = sample / 2;
                        sample
                    }
                    Some(old) => {
                        self.variation = self
                            .variation
                            .saturating_mul(3)
                            .saturating_add(old.abs_diff(sample))
                            / 4;
                        old.saturating_mul(7).saturating_add(sample) / 8
                    }
                };
                self.srtt = Some(mean);
                self.rto = mean
                    .saturating_add(self.variation.saturating_mul(4))
                    .clamp(self.second, self.second.saturating_mul(4));
            }
        }
        Some(advance)
    }
}

pub struct Receiver {
    next: u32,
    capacity: usize,
    buffered: usize,
    closed: bool,
}

impl Receiver {
    pub fn new(next: u32, capacity: usize) -> Self {
        Self {
            next,
            capacity,
            buffered: 0,
            closed: false,
        }
    }

    pub fn next_seq(&self) -> u32 {
        self.next
    }

    pub fn buffered(&self) -> usize {
        self.buffered
    }

    pub fn window(&self) -> u16 {
        (self.capacity - self.buffered).min(32768) as u16
    }

    pub fn closed(&self) -> bool {
        self.closed
    }

    pub fn consume(&mut self, len: usize) {
        self.buffered -= len;
    }

    /// Only delivered bytes and an in-order FIN consume sequence space.
    pub fn accept(&mut self, seq: u32, len: usize, fin: bool) -> usize {
        if self.closed || seq != self.next {
            return 0;
        }
        let take = len.min(self.window() as usize);
        self.closed = fin && take == len && take < self.window() as usize;
        self.next = self.next.wrapping_add(take as u32 + self.closed as u32);
        self.buffered += take;
        take
    }
}
