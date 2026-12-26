//! Connect the stop-and-wait sender and receiver to the existing wiped buffers.

use super::{cntpct, nb, tcp_poll, tcp_send, Tcp, BODY_MAX, RX_SCRATCH, TLS_STREAM_MAX};
use crate::proto::{self, transport::Action, RecvBudget};

#[derive(Clone, Copy)]
pub(super) enum Input {
    Http,
    Tls,
}

impl Input {
    pub(super) fn capacity(self) -> usize {
        match self {
            Self::Http => BODY_MAX,
            Self::Tls => TLS_STREAM_MAX,
        }
    }
}

impl Tcp {
    pub(super) fn ack(&self) {
        tcp_send(self, self.tx.next_seq(), proto::TCP_ACK, &[]);
    }

    pub(super) fn write(&mut self, mut data: &[u8], budget: &mut RecvBudget) -> Option<()> {
        while !data.is_empty() {
            let now = cntpct();
            if self.rx.closed() || budget.over_budget(now) {
                return None;
            }
            match self.tx.poll(now, data.len()) {
                Action::Timeout => return None,
                Action::Wait => {}
                Action::Send { seq, len } => {
                    if !tcp_send(self, seq, proto::TCP_PSH | proto::TCP_ACK, &data[..len]) {
                        return None;
                    }
                }
            }
            let acknowledged = self.receive(budget)?;
            data = &data[acknowledged..];
        }
        Some(())
    }

    /// An ACK can carry the first response bytes, even while write is waiting.
    pub(super) fn receive(&mut self, budget: &mut RecvBudget) -> Option<usize> {
        let mut payload = [0u8; RX_SCRATCH];
        let Some(seg) = tcp_poll(self, &mut payload, budget) else {
            return Some(0);
        };
        if seg.flags & proto::TCP_RST != 0 {
            return None;
        }
        if seg.flags & (proto::TCP_SYN | proto::TCP_ACK) != proto::TCP_ACK {
            return Some(0);
        }
        if seg.seq != self.rx.next_seq() {
            self.ack();
            return Some(0);
        }
        let Some(advance) = self.tx.acknowledge(cntpct(), seg.ack, seg.window) else {
            return Some(0);
        };
        let fin = seg.flags & proto::TCP_FIN != 0;
        if seg.data_len > 0 || fin {
            let start = self.rx.buffered();
            let take = self.rx.accept(seg.seq, seg.data_len, fin);
            let dst: &mut [u8] = unsafe {
                match self.input {
                    Input::Http => &mut (*nb()).body,
                    Input::Tls => &mut (*nb()).tls.stream,
                }
            };
            dst[start..start + take].copy_from_slice(&payload[..take]);
            self.ack();
        }
        Some(advance)
    }
}
