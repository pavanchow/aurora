//! Pure transport-and-resolver logic layered on the existing IPv4 stack: UDP,
//! DNS (A-record query build and response parse with name compression), TCP
//! segment build and parse, and HTTP/1.1 response parsing.
//!
//! Everything here is a pure function over byte slices with no hardware access,
//! no `asm!`, and no MMIO, so the exact code the kernel runs is unit-tested on
//! the host through the `aurora-logic` crate. The I/O side (virtio-net frames,
//! ARP, timing, the TCP driver loop) lives in `net.rs` and calls into this.

use alloc::string::String;

/// IPv4 protocol numbers.
pub const IP_PROTO_UDP: u8 = 17;
pub const IP_PROTO_TCP: u8 = 6;

// --- Internet checksum -------------------------------------------------------

/// Accumulate a 16-bit ones-complement sum over `data` into `acc`.
fn sum16(data: &[u8], mut acc: u32) -> u32 {
    let mut i = 0;
    while i + 1 < data.len() {
        acc += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        acc += (data[i] as u32) << 8;
    }
    acc
}

/// Fold and complement a running checksum accumulator into the final 16-bit word.
fn fold(mut acc: u32) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

/// Standalone IPv4 header checksum over `hdr`.
pub fn ipv4_checksum(hdr: &[u8]) -> u16 {
    fold(sum16(hdr, 0))
}

/// Transport checksum (UDP or TCP) over the IPv4 pseudo-header plus `transport`.
/// The pseudo-header is src IP, dst IP, a zero byte, the protocol, and the
/// transport length. `transport` must already carry a zeroed checksum field.
pub fn transport_checksum(src: [u8; 4], dst: [u8; 4], proto: u8, transport: &[u8]) -> u16 {
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src);
    pseudo[4..8].copy_from_slice(&dst);
    pseudo[8] = 0;
    pseudo[9] = proto;
    pseudo[10..12].copy_from_slice(&(transport.len() as u16).to_be_bytes());
    let acc = sum16(&pseudo, 0);
    let mut c = fold(sum16(transport, acc));
    // A computed UDP checksum of zero is transmitted as all-ones (0xffff).
    if c == 0 && proto == IP_PROTO_UDP {
        c = 0xffff;
    }
    c
}

// --- UDP ---------------------------------------------------------------------

/// Build a UDP datagram (header + payload) into `out`, with the checksum filled
/// from the IPv4 pseudo-header. Returns the datagram length, or None if `out` is
/// too small.
pub fn build_udp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let total = 8 + payload.len();
    if out.len() < total {
        return None;
    }
    out[0..2].copy_from_slice(&src_port.to_be_bytes());
    out[2..4].copy_from_slice(&dst_port.to_be_bytes());
    out[4..6].copy_from_slice(&(total as u16).to_be_bytes());
    out[6..8].copy_from_slice(&0u16.to_be_bytes()); // checksum zero for now
    out[8..total].copy_from_slice(payload);
    let c = transport_checksum(src_ip, dst_ip, IP_PROTO_UDP, &out[..total]);
    out[6..8].copy_from_slice(&c.to_be_bytes());
    Some(total)
}

/// Parse a UDP datagram, returning `(src_port, dst_port, payload_offset,
/// payload_len)`. Does not verify the checksum (many stacks send zero).
pub fn parse_udp(dgram: &[u8]) -> Option<(u16, u16, usize, usize)> {
    if dgram.len() < 8 {
        return None;
    }
    let src = u16::from_be_bytes([dgram[0], dgram[1]]);
    let dst = u16::from_be_bytes([dgram[2], dgram[3]]);
    let len = u16::from_be_bytes([dgram[4], dgram[5]]) as usize;
    if len < 8 || len > dgram.len() {
        return None;
    }
    Some((src, dst, 8, len - 8))
}

// --- DNS ---------------------------------------------------------------------

/// Encode a hostname as DNS labels into `out` starting at `pos`, terminated by a
/// zero length byte. Returns the position after the terminator.
fn encode_name(name: &str, out: &mut [u8], mut pos: usize) -> Option<usize> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() {
        return None;
    }
    for label in name.split('.') {
        if label.is_empty() {
            return None;
        }
        let l = label.len();
        if l > 63 || pos + 1 + l >= out.len() {
            return None;
        }
        out[pos] = l as u8;
        pos += 1;
        out[pos..pos + l].copy_from_slice(label.as_bytes());
        pos += l;
    }
    if pos >= out.len() {
        return None;
    }
    out[pos] = 0;
    pos += 1;
    Some(pos)
}

/// Build a DNS query for the A record of `name` with transaction id `id` and the
/// recursion-desired flag set. Returns the message length.
pub fn build_dns_query(id: u16, name: &str, out: &mut [u8]) -> Option<usize> {
    if out.len() < 12 {
        return None;
    }
    out[0..2].copy_from_slice(&id.to_be_bytes());
    out[2..4].copy_from_slice(&0x0100u16.to_be_bytes()); // RD=1, standard query
    out[4..6].copy_from_slice(&1u16.to_be_bytes()); // qdcount
    out[6..8].copy_from_slice(&0u16.to_be_bytes()); // ancount
    out[8..10].copy_from_slice(&0u16.to_be_bytes()); // nscount
    out[10..12].copy_from_slice(&0u16.to_be_bytes()); // arcount
    let mut pos = encode_name(name, out, 12)?;
    if pos + 4 > out.len() {
        return None;
    }
    out[pos..pos + 2].copy_from_slice(&1u16.to_be_bytes()); // QTYPE A
    out[pos + 2..pos + 4].copy_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    pos += 4;
    Some(pos)
}

/// Advance past a DNS name at `pos`, honouring compression pointers. Returns the
/// position of the first byte after the name (for a pointer, two bytes on).
fn skip_name(msg: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        if pos >= msg.len() {
            return None;
        }
        let len = msg[pos];
        if len & 0xc0 == 0xc0 {
            // Compression pointer: two bytes, and the name ends here.
            return if pos + 2 <= msg.len() {
                Some(pos + 2)
            } else {
                None
            };
        }
        if len == 0 {
            return Some(pos + 1);
        }
        pos += 1 + len as usize;
    }
}


/// Decode a compressed DNS name at `pos` into a dot-joined ASCII buffer, with
/// pointers followed under a loop bound. Used to bind answer owners to the
/// queried name (or the target of a preceding CNAME).
fn dns_name_to_buf(msg: &[u8], mut pos: usize, out: &mut [u8; 256]) -> Option<usize> {
    let mut len = 0usize;
    let mut jumps = 0usize;
    let mut wire = 0usize;
    loop {
        let b = *msg.get(pos)?;
        if b & 0xc0 == 0xc0 {
            let lo = *msg.get(pos + 1)? as usize;
            let ptr = (((b & 0x3f) as usize) << 8) | lo;
            if ptr >= msg.len() {
                return None;
            }
            jumps += 1;
            if jumps > 32 {
                return None;
            }
            pos = ptr;
            continue;
        }
        if b & 0xc0 != 0 {
            return None;
        }
        if b == 0 {
            return Some(len);
        }
        let l = b as usize;
        if l > 63 {
            return None;
        }
        if len > 0 {
            if len >= out.len() {
                return None;
            }
            out[len] = b'.';
            len += 1;
        }
        if len + l > out.len() {
            return None;
        }
        let end = pos.checked_add(1 + l)?;
        let label = msg.get(pos + 1..end)?;
        out[len..len + l].copy_from_slice(label);
        len += l;
        wire += l + 1;
        if wire > 255 {
            return None;
        }
        pos = end;
    }
}

/// Result of parsing a DNS response.
#[derive(Debug, PartialEq, Eq)]
pub enum DnsResult {
    /// The first A record found.
    Ipv4([u8; 4]),
    /// A well-formed response with no A record (or a non-zero rcode).
    NoAddress,
    /// The id did not match, or the message was malformed.
    Invalid,
}

/// Compare an uncompressed DNS name at `pos` with `want_name` (case-insensitive
/// ASCII labels, optional trailing dot). Returns the position after the root
/// label. Compression pointers are rejected in the echoed question.
fn dns_question_name(msg: &[u8], mut pos: usize, want_name: &str) -> Option<usize> {
    let want = want_name.strip_suffix('.').unwrap_or(want_name).as_bytes();
    let mut wi = 0usize;
    loop {
        let len = *msg.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            return if wi == want.len() { Some(pos) } else { None };
        }
        if len > 63 || len & 0xc0 != 0 {
            return None;
        }
        if wi > 0 {
            if want.get(wi) != Some(&b'.') {
                return None;
            }
            wi += 1;
        }
        let end = pos.checked_add(len)?;
        let label = msg.get(pos..end)?;
        let expected = want.get(wi..wi.checked_add(len)?)?;
        if !expected.eq_ignore_ascii_case(label) {
            return None;
        }
        wi += len;
        pos = end;
    }
}

/// Parse a DNS response, returning the first A record whose class is IN. Requires
/// exactly one echoed question matching `want_name` (case-insensitive), QTYPE A,
/// QCLASS IN; the original query used one of each. The answer owner names may
/// use compression pointers.
pub fn parse_dns_response(msg: &[u8], want_id: u16, want_name: &str) -> DnsResult {
    if msg.len() < 12 {
        return DnsResult::Invalid;
    }
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    if id != want_id {
        return DnsResult::Invalid;
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if flags & 0x8000 == 0 {
        return DnsResult::Invalid; // not a response
    }
    if flags & 0x000f != 0 {
        return DnsResult::NoAddress; // non-zero rcode
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    if qd != 1 {
        return DnsResult::Invalid;
    }
    let mut pos = match dns_question_name(msg, 12, want_name) {
        Some(p) => p,
        None => return DnsResult::Invalid,
    };
    if pos + 4 > msg.len() {
        return DnsResult::Invalid;
    }
    if msg[pos..pos + 2] != [0, 1] || msg[pos + 2..pos + 4] != [0, 1] {
        return DnsResult::Invalid; // echoed QTYPE must be A, QCLASS IN
    }
    pos += 4;
    // Expected owner: the queried name, then each CNAME target in the answer
    // chain. Answer records for unrelated names must not be accepted.
    let want = want_name.strip_suffix('.').unwrap_or(want_name).as_bytes();
    if want.len() > 255 {
        return DnsResult::Invalid;
    }
    let mut expected = [0u8; 256];
    expected[..want.len()].copy_from_slice(want);
    let mut expected_len = want.len();
    // Walk the answer section.
    for _ in 0..an {
        let mut owner = [0u8; 256];
        let owner_len = match dns_name_to_buf(msg, pos, &mut owner) {
            Some(n) => n,
            None => return DnsResult::Invalid,
        };
        if owner_len != expected_len
            || !owner[..owner_len].eq_ignore_ascii_case(&expected[..expected_len])
        {
            return DnsResult::Invalid;
        }
        pos = match skip_name(msg, pos) {
            Some(p) => p,
            None => return DnsResult::Invalid,
        };
        if pos + 10 > msg.len() {
            return DnsResult::Invalid;
        }
        let rtype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let rclass = u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]);
        let rdlen = u16::from_be_bytes([msg[pos + 8], msg[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > msg.len() {
            return DnsResult::Invalid;
        }
        if rtype == 5 && rclass == 1 {
            // CNAME: its target becomes the only expected owner for the next
            // record. The name must consume exactly the rdata.
            let end = pos + rdlen;
            if skip_name(msg, pos) != Some(end) {
                return DnsResult::Invalid;
            }
            expected_len = match dns_name_to_buf(msg, pos, &mut expected) {
                Some(n) => n,
                None => return DnsResult::Invalid,
            };
            pos = end;
            continue;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            return DnsResult::Ipv4([msg[pos], msg[pos + 1], msg[pos + 2], msg[pos + 3]]);
        }
        pos += rdlen; // other record for the expected name, keep looking
    }
    DnsResult::NoAddress
}

// --- TCP ---------------------------------------------------------------------

#[path = "net/transport.rs"]
pub mod transport;

/// TCP flag bits.
pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;

/// A parsed TCP segment: sequence/ack numbers, flags, and the payload slice
/// offset and length within the segment.
#[derive(Debug, PartialEq, Eq)]
pub struct TcpSeg {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub data_off: usize,
    pub data_len: usize,
}

/// Build a TCP segment (header, no options, plus payload) into `out` with the
/// checksum filled from the IPv4 pseudo-header. Returns the segment length.
#[allow(clippy::too_many_arguments)]
pub fn build_tcp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let total = 20 + payload.len();
    if out.len() < total {
        return None;
    }
    out[0..2].copy_from_slice(&src_port.to_be_bytes());
    out[2..4].copy_from_slice(&dst_port.to_be_bytes());
    out[4..8].copy_from_slice(&seq.to_be_bytes());
    out[8..12].copy_from_slice(&ack.to_be_bytes());
    out[12] = 5 << 4; // data offset 5 words (20 bytes), no options
    out[13] = flags;
    out[14..16].copy_from_slice(&window.to_be_bytes());
    out[16..18].copy_from_slice(&0u16.to_be_bytes()); // checksum zero for now
    out[18..20].copy_from_slice(&0u16.to_be_bytes()); // urgent pointer
    out[20..total].copy_from_slice(payload);
    let c = transport_checksum(src_ip, dst_ip, IP_PROTO_TCP, &out[..total]);
    out[16..18].copy_from_slice(&c.to_be_bytes());
    Some(total)
}

/// Parse a TCP segment header, returning the fields and the payload location.
pub fn parse_tcp(seg: &[u8]) -> Option<TcpSeg> {
    if seg.len() < 20 {
        return None;
    }
    let src_port = u16::from_be_bytes([seg[0], seg[1]]);
    let dst_port = u16::from_be_bytes([seg[2], seg[3]]);
    let seq = u32::from_be_bytes([seg[4], seg[5], seg[6], seg[7]]);
    let ack = u32::from_be_bytes([seg[8], seg[9], seg[10], seg[11]]);
    let data_off = ((seg[12] >> 4) as usize) * 4;
    let flags = seg[13];
    let window = u16::from_be_bytes([seg[14], seg[15]]);
    if data_off < 20 || data_off > seg.len() {
        return None;
    }
    Some(TcpSeg {
        src_port,
        dst_port,
        seq,
        ack,
        flags,
        window,
        data_off,
        data_len: seg.len() - data_off,
    })
}

// --- Total per-operation receive budget --------------------------------------

/// A total, absolute receive budget for one whole fetch operation, metering both
/// wall-clock time and total wire bytes.
///
/// This is the universal fix for a receive-path slowloris. The per-record idle
/// counters elsewhere reset whenever a byte arrives, so a peer that dribbles one
/// byte at a time (never completing a record) keeps every idle counter pinned to
/// zero and pins the single core forever. This budget is different: the deadline
/// is ABSOLUTE for the operation. A byte arriving does NOT reset it. The byte cap
/// likewise counts every byte pulled off the wire, including bytes accumulating
/// inside a record that never completes, so even a fast flood that completes
/// nothing is bounded.
///
/// The wall-clock is supplied by the caller as a monotonic tick (the ARM generic
/// timer in the kernel, a synthetic value in host tests), keeping this type pure
/// and host-testable.
#[derive(Clone)]
pub struct RecvBudget {
    start: u64,
    deadline_ticks: u64,
    bytes: usize,
    max_bytes: usize,
    over_bytes: bool,
}

impl RecvBudget {
    /// Start a budget at tick `now`, expiring after `deadline_ticks` more ticks
    /// or after `max_bytes` total wire bytes, whichever comes first.
    pub fn new(now: u64, deadline_ticks: u64, max_bytes: usize) -> Self {
        Self {
            start: now,
            deadline_ticks,
            bytes: 0,
            max_bytes,
            over_bytes: false,
        }
    }

    /// True once the elapsed ticks since `start` exceed the deadline. Monotonic
    /// tick source, so `wrapping_sub` is only defensive against a counter wrap.
    pub fn time_exceeded(&self, now: u64) -> bool {
        now.wrapping_sub(self.start) > self.deadline_ticks
    }

    /// Charge `n` wire bytes. Returns `true` while within the byte cap and
    /// `false` the moment it is crossed; the over-budget state is sticky.
    pub fn charge(&mut self, n: usize) -> bool {
        self.bytes = self.bytes.saturating_add(n);
        if self.bytes > self.max_bytes {
            self.over_bytes = true;
        }
        !self.over_bytes
    }

    /// True once the byte cap has been crossed.
    pub fn bytes_exceeded(&self) -> bool {
        self.over_bytes
    }

    /// The single check a receive loop makes each iteration: either the absolute
    /// deadline passed or the byte cap was crossed.
    pub fn over_budget(&self, now: u64) -> bool {
        self.over_bytes || self.time_exceeded(now)
    }

    #[allow(dead_code)] // used by host tests and available for diagnostics
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

// --- HTTP/1.1 ----------------------------------------------------------------

/// Parse exactly one status line: HTTP/1.0 or HTTP/1.1, SP, three digits, then
/// an optional SP + reason phrase. A missing delimiter cannot borrow a space
/// from a header or the body.
fn parse_http_status_line(raw: &[u8]) -> Option<u16> {
    let line = raw.strip_suffix(b"\r").unwrap_or(raw);
    if line.contains(&b'\r') {
        return None;
    }
    let rest = line
        .strip_prefix(b"HTTP/1.0 ")
        .or_else(|| line.strip_prefix(b"HTTP/1.1 "))?;
    let code = rest.get(..3)?;
    if !code.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if rest.len() > 3 && rest.get(3) != Some(&b' ') {
        return None;
    }
    if rest.get(3..).unwrap_or(&[]).iter().any(|&b| b == 0x7f || (b < 0x20 && b != b'\t')) {
        return None;
    }
    let status =
        (code[0] - b'0') as u16 * 100 + (code[1] - b'0') as u16 * 10 + (code[2] - b'0') as u16;
    Some(status)
}

/// Parse an HTTP response: the status code from the status line and the offset
/// where the body begins (just past the blank line). Returns `(status, body_off)`.
pub fn parse_http_response(resp: &[u8]) -> Option<(u16, usize)> {
    let status_line = resp.split(|&b| b == b'\n').next()?;
    let status = parse_http_status_line(status_line)?;
    // Body starts after the first CRLFCRLF (or LFLF as a fallback).
    let body_off = find_body(resp)?;
    Some((status, body_off))
}

fn find_body(resp: &[u8]) -> Option<usize> {
    // Pick the earliest terminator. Searching for CRLFCRLF anywhere first (the
    // old behaviour) lets an LF-only head borrow a later CRLFCRLF from its body,
    // turning body bytes into attacker-controlled headers.
    let mut best: Option<usize> = None;
    for i in 0..resp.len().saturating_sub(1) {
        let end = if i + 4 <= resp.len() && &resp[i..i + 4] == b"\r\n\r\n" {
            i + 4
        } else if &resp[i..i + 2] == b"\n\n" {
            i + 2
        } else {
            continue;
        };
        if best.is_none_or(|b| end < b) {
            best = Some(end);
        }
    }
    best
}

fn trim_http_ows(mut line: &[u8]) -> &[u8] {
    while let Some((first, rest)) = line.split_first() {
        if *first == b' ' || *first == b'\t' {
            line = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = line.split_last() {
        if *last == b' ' || *last == b'\t' || *last == b'\r' {
            line = rest;
        } else {
            break;
        }
    }
    line
}

/// Return the value of one response header, without its optional OWS, by
/// ASCII-case-insensitive field name. Only the header region (before `body_off`)
/// is searched; duplicate fields return the first, and obs-fold is treated as
/// invalid rather than concatenated.
pub fn http_header_value<'a>(resp: &'a [u8], body_off: usize, name: &[u8]) -> Option<&'a [u8]> {
    let head = resp.get(..body_off)?;
    let mut lines = head.split(|&b| b == b'\n');
    lines.next()?; // status line
    for raw in lines {
        if raw.starts_with(b" ") || raw.starts_with(b"\t") {
            return None; // obs-fold is not a valid modern field line
        }
        let line = trim_http_ows(raw);
        if line.is_empty() {
            break;
        }
        let colon = line.iter().position(|&b| b == b':')?;
        let key = trim_http_ows(&line[..colon]);
        if key.eq_ignore_ascii_case(name) {
            return Some(trim_http_ows(&line[colon + 1..]));
        }
    }
    None
}

/// Parse Content-Length when present. Outer `None`: no header. `Some(None)`:
/// present but not a bounded decimal. `Some(Some(n))`: valid value.
pub fn http_content_length(resp: &[u8], body_off: usize) -> Option<Option<usize>> {
    let value = http_header_value(resp, body_off, b"content-length")?;
    if value.is_empty() || value.len() > 18 || !value.iter().all(|b| b.is_ascii_digit()) {
        return Some(None);
    }
    let mut n = 0usize;
    for &b in value {
        n = n.checked_mul(10)?.checked_add((b - b'0') as usize)?;
    }
    Some(Some(n))
}

pub const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_HTTP_HEADER_LINES: usize = 64;

/// The only transfer coding Aurora decodes is a single `chunked` token. A
/// comma list, parameters, or another coding is unsupported and must fail
/// closed instead of the client ignoring it and trusting the bytes as a body.
fn is_single_chunked(value: &[u8]) -> bool {
    let mut parts = value.split(|&b| b == b',').map(trim_http_ows);
    let Some(first) = parts.next() else { return false };
    first.eq_ignore_ascii_case(b"chunked") && parts.next().is_none()
}

fn hdr_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Validate the response head before the client trusts any parsed field:
/// bounded size/line count, no NUL or bare CR, no obs-fold, and a token-only
/// field name followed by a colon. The body is not inspected.
pub fn validate_http_headers(resp: &[u8], body_off: usize) -> bool {
    if body_off > MAX_HTTP_HEADER_BYTES || body_off > resp.len() {
        return false;
    }
    let head = &resp[..body_off];
    if head.contains(&0) {
        return false;
    }
    let mut lines = head.split(|&b| b == b'\n');
    let Some(status_line) = lines.next() else {
        return false;
    };
    if parse_http_status_line(status_line).is_none() {
        return false;
    }
    let mut header_lines = 0usize;
    let mut saw_content_length = false;
    let mut saw_transfer_encoding = false;
    for raw in lines {
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        if line.contains(&b'\r') || line.starts_with(b" ") || line.starts_with(b"\t") {
            return false;
        }
        if line.is_empty() {
            break;
        }
        header_lines += 1;
        if header_lines > MAX_HTTP_HEADER_LINES {
            return false;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return false;
        };
        if colon == 0 || !line[..colon].iter().all(|&b| hdr_token_byte(b)) {
            return false;
        }
        let key = &line[..colon];
        if key.eq_ignore_ascii_case(b"content-length") {
            if saw_content_length {
                return false;
            }
            saw_content_length = true;
        }
        if key.eq_ignore_ascii_case(b"transfer-encoding") {
            if saw_transfer_encoding {
                return false;
            }
            if !is_single_chunked(trim_http_ows(&line[colon + 1..])) {
                return false;
            }
            saw_transfer_encoding = true;
        }
    }
    // RFC 7230 3.3.3: conflicting framing signals are not safe to arbitrate.
    // In particular, a chunked response with Content-Length must not silently
    // ignore one of the two body-length claims.
    !(saw_content_length && saw_transfer_encoding)
}

/// Resolve an HTTP `Location` against the absolute URL that produced the
/// redirect. Supports absolute http(s), scheme-relative, absolute-path and
/// relative-path forms. Whitespace/control bytes are rejected so a header value
/// can never smuggle a second request line.
/// Maximum bytes of a URL hostname and request-target accepted by the initial
/// `fetch` parser. Host is the RFC 1035 maximum; target leaves room for the
/// fixed 512-byte GET request buffer. These are small explicit quotas, not parser
/// side effects.
pub const HTTP_HOST_MAX: usize = 253;
pub const HTTP_REQUEST_TARGET_MAX: usize = 256;

pub fn valid_http_target(path: &str) -> bool {
    path.len() <= HTTP_REQUEST_TARGET_MAX
        && path.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b'#')
        && path.starts_with('/')
}

/// Raw DNS query names may end in a dot (FQDN form) and may use underscore
/// labels (common for service records); they are not HTTP hostnames.
pub fn valid_dns_name(name: &str) -> bool {
    let bare = name.strip_suffix('.').unwrap_or(name);
    if bare.is_empty() || bare.len() > HTTP_HOST_MAX {
        return false;
    }
    bare.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

pub fn parse_ipv4(dotted: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = dotted.split('.');
    for o in out.iter_mut() {
        let p = parts.next()?;
        if p.is_empty() || p.len() > 3 {
            return None;
        }
        *o = p.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

pub fn valid_http_host(host: &str) -> bool {
    if host.is_empty() || host.len() > HTTP_HOST_MAX {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    true
}

/// Parse an initial `http://host[:port]/path` URL. Host labels must be DNS
/// syntax (or dotted-decimal IPv4), port must be non-zero, and the request
/// target must be visible ASCII with no fragment. Forbidding all whitespace and
/// control bytes here prevents Host/request-line header injection before the
/// request writer ever sees the pieces.
pub fn parse_http_url(url: &str) -> Option<(bool, &str, u16, &str)> {
    let (tls, rest, default_port) = if let Some(r) = url.strip_prefix("https://") {
        (true, r, 443u16)
    } else {
        (false, url.strip_prefix("http://")?, 80u16)
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rfind(':') {
        Some(i) => (authority.get(..i)?, authority.get(i + 1..)?.parse::<u16>().ok()?),
        None => (authority, default_port),
    };
    if !valid_http_host(host) || port == 0 {
        return None;
    }
    if !valid_http_target(path) {
        return None;
    }
    Some((tls, host, port, path))
}

pub fn resolve_http_location(base: &str, location: &str) -> Option<String> {
    let loc = location.trim();
    if loc.is_empty() || loc.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return Some(String::from(loc));
    }
    let scheme_end = base.find("://")?;
    let scheme = &base[..scheme_end];
    if loc.starts_with("//") {
        return Some(alloc::format!("{}:{}", scheme, loc));
    }
    let after_scheme = scheme_end + 3;
    let rest = &base[after_scheme..];
    let (origin_end, path) = match rest.find('/') {
        Some(i) => (after_scheme + i, &rest[i..]),
        None => (base.len(), "/"),
    };
    let origin = &base[..origin_end];
    if loc.starts_with('/') {
        return Some(alloc::format!("{}{}", origin, loc));
    }
    if loc.starts_with('#') {
        return None;
    }
    let path_only = path.split('?').next().unwrap_or("/");
    if loc.starts_with('?') {
        return Some(alloc::format!("{}{}{}", origin, path_only, loc));
    }
    let dir_end = path_only.rfind('/').map(|i| i + 1).unwrap_or(1);
    Some(alloc::format!("{}{}{}", origin, &path_only[..dir_end], loc))
}

/// True only when the response headers carry a single, bare `chunked` transfer
/// coding. Other codings or a comma list are rejected by the header validator.
pub fn is_chunked_transfer(resp: &[u8], body_off: usize) -> bool {
    match http_header_value(resp, body_off, b"transfer-encoding") {
        Some(value) => is_single_chunked(value),
        None => false,
    }
}

fn find_crlf(data: &[u8]) -> Option<usize> {
    data.windows(2).position(|w| w == b"\r\n")
}

/// Decode an HTTP/1.1 chunked body in place and return its decoded length.
/// Rejects malformed lengths, missing CRLFs, trailers that run off the buffer,
/// and zero chunks without their terminating empty line. The caller treats None
/// as a failed fetch rather than printing partial untrusted framing.
pub fn decode_chunked_in_place(data: &mut [u8]) -> Option<usize> {
    let mut read = 0usize;
    let mut write = 0usize;
    let mut chunks = 0usize;
    loop {
        let rel = find_crlf(data.get(read..)?)?;
        let line_end = read + rel;
        let mut line = &data[read..line_end];
        if let Some(i) = line.iter().position(|&b| b == b';') {
            line = &line[..i];
        }
        line = trim_http_ows(line);
        if line.is_empty() || line.len() > 16 {
            return None;
        }
        let mut size = 0usize;
        for &b in line {
            let d = match b {
                b'0'..=b'9' => (b - b'0') as usize,
                b'a'..=b'f' => (b - b'a' + 10) as usize,
                b'A'..=b'F' => (b - b'A' + 10) as usize,
                _ => return None,
            };
            size = size.checked_mul(16)?.checked_add(d)?;
        }
        read = line_end + 2;
        if size == 0 {
            // Discard optional trailer fields until the terminating empty line.
            loop {
                let rel = find_crlf(data.get(read..)?)?;
                let at = read + rel;
                if at == read {
                    return Some(write);
                }
                read = at + 2;
            }
        }
        let need = size.checked_add(2)?;
        if data.get(read..)?.len() < need || write.checked_add(size)? > data.len() {
            return None;
        }
        data.copy_within(read..read + size, write);
        write += size;
        read += size;
        if data.get(read..read + 2)? != b"\r\n" {
            return None;
        }
        read += 2;
        chunks += 1;
        if chunks > 1_000_000 {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recv_budget_time_deadline_is_absolute() {
        // 1000-tick deadline, a huge byte cap so only time can trip it.
        let b = RecvBudget::new(100, 1000, usize::MAX);
        assert!(!b.over_budget(100)); // start
        assert!(!b.over_budget(1100)); // exactly at the deadline, still ok
        assert!(b.over_budget(1101)); // one tick past: expired
        assert!(b.time_exceeded(5000));
    }

    #[test]
    fn recv_budget_a_byte_does_not_reset_the_deadline() {
        // The slowloris property: charging bytes must never push the deadline
        // out. The deadline is measured only from `start`, regardless of traffic.
        let mut b = RecvBudget::new(0, 1000, usize::MAX);
        for now in [200u64, 400, 600, 800, 1000] {
            assert!(b.charge(1)); // a byte trickles in, well under the cap
            assert!(!b.over_budget(now));
        }
        // Time still runs out at the same absolute point despite the traffic.
        assert!(b.over_budget(1001));
    }

    #[test]
    fn recv_budget_byte_cap_trips_and_is_sticky() {
        // Small byte cap, effectively infinite time: only bytes can trip it.
        let mut b = RecvBudget::new(0, u64::MAX, 100);
        assert!(b.charge(60));
        assert!(!b.bytes_exceeded());
        assert!(!b.charge(50)); // 110 > 100: crosses the cap
        assert!(b.bytes_exceeded());
        assert!(b.over_budget(0)); // over even though time has not moved
                                   // The state is sticky and saturates rather than wrapping.
        assert!(!b.charge(usize::MAX));
        assert!(b.bytes_exceeded());
    }

    #[test]
    fn recv_budget_resolver_deadline_bounds_a_dribbling_nameserver() {
        // The DNS/ARP/ICMP resolvers use the same RecvBudget with a few-second
        // absolute deadline. Model a nameserver that dribbles non-matching frames:
        // every poll charges a byte (so any idle counter would reset), yet the
        // absolute deadline still trips at the same point and is never pushed out.
        let freq = 62_500_000u64; // a representative generic-timer frequency
        let deadline = freq * 4; // RESOLVE_DEADLINE_SECS = 4
        let start = 1_000_000u64;
        let mut b = RecvBudget::new(start, deadline, RECV_MAX_TEST);
        // Three seconds of dribbled frames: still within the deadline.
        for s in 1..=3 {
            assert!(b.charge(60)); // a frame arrives, well under the cap
            assert!(!b.over_budget(start + freq * s));
        }
        // Just past four seconds the absolute deadline trips regardless of traffic.
        assert!(b.over_budget(start + deadline + 1));
    }

    const RECV_MAX_TEST: usize = 4 * 1024 * 1024;

    #[test]
    fn recv_budget_legit_fetch_stays_within_budget() {
        // A real fetch: a few hundred KB within a second, far under a multi-MB
        // cap and a multi-second deadline, never trips.
        let mut b = RecvBudget::new(0, 1_000_000_000, 4 * 1024 * 1024);
        for _ in 0..256 {
            assert!(b.charge(1400)); // ~358 KB total
        }
        assert!(!b.over_budget(500_000_000)); // half the deadline elapsed
        assert_eq!(b.bytes(), 256 * 1400);
    }
}
