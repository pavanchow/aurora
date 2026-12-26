//! Shared TCP framing and one-step operations for single and paired transfers.

use super::{
    cntfrq, cntpct, nb, tcp_poll, tcp_send, Tcp, BODY_MAX, ET_IPV4, OUR_IP, RX_SCRATCH,
    TLS_STREAM_MAX,
};
use crate::proto::{
    self,
    transport::{Action, Receiver, Sender},
    RecvBudget, TcpSeg,
};

#[derive(Clone, Copy)]
pub(super) enum Input {
    Http,
    SecondHttp,
    Tls,
}

impl Input {
    pub(super) fn capacity(self) -> usize {
        match self {
            Self::Http | Self::SecondHttp => BODY_MAX,
            Self::Tls => TLS_STREAM_MAX,
        }
    }
}

pub(super) fn parse_frame(rx: &[u8]) -> Option<([u8; 4], TcpSeg, &[u8])> {
    if rx.len() < 34
        || rx[12..14] != ET_IPV4.to_be_bytes()
        || rx[14] >> 4 != 4
        || rx[23] != proto::IP_PROTO_TCP
        || rx[30..34] != OUR_IP
        || u16::from_be_bytes([rx[20], rx[21]]) & 0x3fff != 0
    {
        return None;
    }
    let ip_len = u16::from_be_bytes([rx[16], rx[17]]) as usize;
    let header = ((rx[14] & 0x0f) as usize) * 4;
    let data = rx.get(14 + header..14 + ip_len)?;
    let src = [rx[26], rx[27], rx[28], rx[29]];
    if header < 20
        || proto::ipv4_checksum(&rx[14..14 + header]) != 0
        || proto::transport_checksum(src, OUR_IP, proto::IP_PROTO_TCP, data) != 0
    {
        return None;
    }
    let seg = proto::parse_tcp(data)?;
    let payload = &data[seg.data_off..];
    Some((src, seg, payload))
}

impl Tcp {
    pub(super) fn matches(&self, ip: [u8; 4], seg: &TcpSeg) -> bool {
        ip == self.dst_ip
            && seg.src_port == self.dst_port
            && seg.dst_port == self.src_port
            && (seg.flags & proto::TCP_RST == 0 || seg.seq == self.rx.next_seq())
    }

    pub(super) fn establish(&mut self, seg: &TcpSeg) -> bool {
        if seg.flags & (proto::TCP_SYN | proto::TCP_ACK | proto::TCP_FIN | proto::TCP_RST)
            != (proto::TCP_SYN | proto::TCP_ACK)
            || seg.ack != self.tx.next_seq().wrapping_add(1)
            || seg.data_len != 0
        {
            return false;
        }
        self.rx = Receiver::new(seg.seq.wrapping_add(1), self.input.capacity());
        self.tx = Sender::new(seg.ack, seg.window, cntfrq());
        self.ack();
        true
    }

    pub(super) fn ack(&self) {
        tcp_send(self, self.tx.next_seq(), proto::TCP_ACK, &[]);
    }

    pub(super) fn send_step(&mut self, now: u64, data: &[u8]) -> Option<bool> {
        match self.tx.poll(now, data.len()) {
            Action::Timeout => None,
            Action::Wait => Some(false),
            Action::Send { seq, len } => {
                let start = self.tx.offset(seq);
                let payload = data.get(start..start + len)?;
                tcp_send(self, seq, proto::TCP_PSH | proto::TCP_ACK, payload).then_some(true)
            }
        }
    }

    pub(super) fn write(&mut self, mut data: &[u8], budget: &mut RecvBudget) -> Option<()> {
        while !data.is_empty() {
            let now = cntpct();
            if self.rx.closed() || budget.over_budget(now) {
                return None;
            }
            if self.send_step(now, data)? {
                continue;
            }
            let acknowledged = self.receive(budget)?;
            data = &data[acknowledged..];
        }
        Some(())
    }

    pub(super) fn receive(&mut self, budget: &mut RecvBudget) -> Option<usize> {
        let mut payload = [0u8; RX_SCRATCH];
        let Some(seg) = tcp_poll(self, &mut payload, budget) else {
            return Some(0);
        };
        self.accept(seg, &payload)
    }

    /// An ACK can carry the first response bytes, even while write is waiting.
    pub(super) fn accept(&mut self, seg: TcpSeg, payload: &[u8]) -> Option<usize> {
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
                    Input::SecondHttp => &mut (*nb()).second_body,
                    Input::Tls => &mut (*nb()).tls.stream,
                }
            };
            dst[start..start + take].copy_from_slice(&payload[..take]);
            self.ack();
        }
        Some(advance)
    }
}
