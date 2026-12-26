//! Two independent HTTP clients share one polled NIC. Name and ARP resolution precede both SYNs.

use super::{
    cntfrq, cntpct, http, init, nb, new_recv_budget, next_hop_mac, print_untrusted, rand16, rand32,
    recv_frame_now, resolve_host, tcp, tcp_send, Input, Receiver, Sender, Tcp,
};
use crate::{
    print, println,
    proto::{self, RecvBudget, TcpSeg},
    session,
};

#[derive(PartialEq)]
enum Phase {
    Syn { attempts: u8, last: u64 },
    Open,
    Complete,
    Failed,
}

struct Stream {
    tcp: Tcp,
    phase: Phase,
    budget: RecvBudget,
    request: [u8; 640],
    length: usize,
    acked: usize,
}

type Target<'a> = (&'a str, u16, &'a str);

fn targets(args: &str) -> Option<[Target<'_>; 2]> {
    let mut words = args.split_whitespace();
    let mut next = || {
        let (tls, host, port, path) = proto::parse_http_url(words.next()?)?;
        (!tls).then_some((host, port, path))
    };
    let pair = [next()?, next()?];
    words.next().is_none().then_some(pair)
}

impl Stream {
    fn new((host, port, path): Target<'_>, input: Input, src_port: u16) -> Option<Self> {
        let ip = resolve_host(host)?;
        let mac = next_hop_mac(ip)?;
        let mut request = [0u8; 640];
        let mut writer = http::ReqWriter::new(&mut request);
        writer.put(b"GET ");
        writer.put(path.as_bytes());
        writer.put(b" HTTP/1.1\r\nHost: ");
        writer.put(host.as_bytes());
        if port != 80 {
            writer.put(b":");
            super::put_decimal(&mut writer, port as usize);
        }
        writer.put(b"\r\nConnection: close\r\n\r\n");
        if writer.overflowed() {
            return None;
        }
        let length = writer.len();
        Some(Self {
            tcp: Tcp {
                dst_ip: ip,
                dst_mac: mac,
                dst_port: port,
                src_port,
                tx: Sender::new(rand32(), 0, cntfrq()),
                rx: Receiver::new(0, input.capacity()),
                input,
            },
            phase: Phase::Syn {
                attempts: 0,
                last: 0,
            },
            budget: new_recv_budget(),
            request,
            length,
            acked: 0,
        })
    }

    fn active(&self) -> bool {
        matches!(self.phase, Phase::Syn { .. } | Phase::Open)
    }

    fn tick(&mut self, now: u64) {
        if !self.active() {
            return;
        }
        if self.budget.over_budget(now) {
            self.phase = Phase::Failed;
            return;
        }
        match &mut self.phase {
            Phase::Syn { attempts, last } => {
                if *attempts != 0 && now.wrapping_sub(*last) < cntfrq() {
                    return;
                }
                *last = now;
                *attempts += 1;
                if *attempts > 6
                    || !tcp_send(&self.tcp, self.tcp.tx.next_seq(), proto::TCP_SYN, &[])
                {
                    self.phase = Phase::Failed;
                }
            }
            Phase::Open
                if self
                    .tcp
                    .send_step(now, &self.request[self.acked..self.length])
                    .is_none() =>
            {
                self.phase = Phase::Failed;
            }
            _ => {}
        }
    }

    fn receive(&mut self, seg: TcpSeg, payload: &[u8], bytes: usize) {
        if !self.budget.charge(bytes) || self.budget.over_budget(cntpct()) {
            self.phase = Phase::Failed;
            return;
        }
        if matches!(self.phase, Phase::Syn { .. }) {
            if self.tcp.establish(&seg) {
                self.phase = Phase::Open;
            } else if seg.flags & (proto::TCP_RST | proto::TCP_ACK)
                == proto::TCP_RST | proto::TCP_ACK
                && seg.ack == self.tcp.tx.next_seq().wrapping_add(1)
            {
                self.phase = Phase::Failed;
            }
            return;
        }
        let Some(advance) = self.tcp.accept(seg, payload) else {
            self.phase = Phase::Failed;
            return;
        };
        self.acked += advance;
        if self.tcp.rx.closed() || self.tcp.rx.window() == 0 {
            self.phase = if self.acked == self.length {
                Phase::Complete
            } else {
                Phase::Failed
            };
            tcp_send(
                &self.tcp,
                self.tcp.tx.next_seq(),
                proto::TCP_FIN | proto::TCP_ACK,
                &[],
            );
        }
    }

    fn report(&self, index: usize) -> Option<()> {
        if self.phase != Phase::Complete {
            return None;
        }
        let body = unsafe {
            if index == 0 {
                &mut (*nb()).body
            } else {
                &mut (*nb()).second_body
            }
        };
        let (status, start, end) = http::finish(&mut body[..self.tcp.rx.buffered()], false)?;
        print!("[pair {}] HTTP {} bytes={} ", index, status, end - start);
        print_untrusted(&body[start..end.min(start + 1024)]);
        println!();
        Some(())
    }
}

fn drive(streams: &mut [Option<Stream>; 2]) {
    let mut noise = new_recv_budget();
    for stream in streams.iter_mut().flatten() {
        stream.budget = noise.clone();
    }
    while streams.iter().flatten().any(Stream::active) {
        let now = cntpct();
        for stream in streams.iter_mut().flatten() {
            stream.tick(now);
        }
        let rx = unsafe { &mut (*nb()).rx_scratch };
        let Some(n) = recv_frame_now(rx) else {
            core::hint::spin_loop();
            continue;
        };
        if let Some((ip, seg, data)) = tcp::parse_frame(&rx[..n]) {
            if let Some(owner) = streams
                .iter_mut()
                .flatten()
                .find(|s| s.active() && s.tcp.matches(ip, &seg))
            {
                owner.receive(seg, data, n);
                continue;
            }
        }
        if !noise.charge(n) {
            return;
        }
    }
}

pub(super) fn fetch(args: &str) {
    let Some(targets) = targets(args) else {
        println!("usage: fetch --pair <http-url> <http-url>");
        return;
    };
    if !targets
        .iter()
        .all(|(host, port, _)| session::net_allowed(host, *port))
    {
        println!("[pair] denied: both destinations require network grants");
        return;
    }
    if !init() {
        println!("[pair] device unavailable");
        return;
    }
    let mut streams = [
        Stream::new(targets[0], Input::Http, 0xc000 | (rand16() & 0x0fff)),
        Stream::new(targets[1], Input::SecondHttp, 0xd000 | (rand16() & 0x0fff)),
    ];
    drive(&mut streams);
    for (index, stream) in streams.iter().enumerate() {
        if stream.as_ref().and_then(|s| s.report(index)).is_none() {
            println!("[pair {}] failed", index);
        }
    }
}
