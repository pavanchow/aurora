//! Stop-and-wait TCP data transfer. Times are monotonic ticks.

const SEGMENT_MAX: usize = 1400;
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

    /// The caller retains the unacknowledged prefix and enforces the overall deadline.
    pub fn poll(&mut self, now: u64, remaining: usize) -> Action {
        if self.window == 0 || remaining == 0 {
            return Action::Wait;
        }
        if self.outstanding == 0 {
            self.outstanding = remaining.min(self.window).min(SEGMENT_MAX);
            self.retries = 0;
        } else {
            if now.wrapping_sub(self.sent) < self.rto {
                return Action::Wait;
            }
            if self.retries == RETRIES {
                return Action::Timeout;
            }
            self.retries += 1;
            self.rto = self
                .rto
                .saturating_mul(2)
                .min(self.second.saturating_mul(4));
        }
        self.sent = now;
        Action::Send {
            seq: self.una,
            len: self.outstanding.min(self.window),
        }
    }

    /// Returns newly acknowledged bytes, rejecting ACKs outside [SND.UNA, SND.NXT].
    pub fn acknowledge(&mut self, now: u64, ack: u32, window: u16) -> Option<usize> {
        let advance = ack.wrapping_sub(self.una) as usize;
        if advance > self.outstanding {
            return None;
        }
        self.window = window as usize;
        if advance != 0 {
            self.una = ack;
            self.outstanding -= advance;
            // A retransmitted segment has no unambiguous RTT sample.
            if self.outstanding == 0 && self.retries == 0 {
                let sample = now.wrapping_sub(self.sent);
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
