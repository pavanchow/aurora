//! Minimal virtio-console control device (non-multiport port 0).
//!
//! The control host speaks a tiny length-bounded frame protocol:
//!   header = magic("ACON") | version(1) | kind(1) | payload_len(le16)
//!   HELLO payload = 16-byte host nonce
//!   CHALLENGE payload = 16-byte device nonce
//!   ERROR payload = 1-byte reason (1 = replayed nonce, 2 = malformed)
//! Exactly one bounded response is written for each accepted input frame. Host
//! nonces must be fresh within a session; wipe resets the device and its state.

use core::ptr::addr_of_mut;

use crate::println;

const MMIO_BASE: usize = 0x0a00_0000;
const MMIO_STRIDE: usize = 0x200;
const MMIO_SLOTS: usize = 32;

const R_MAGIC: usize = 0x000;
const R_DEVICE_ID: usize = 0x008;
const R_DEVICE_FEATURES: usize = 0x010;
const R_DEVICE_FEATURES_SEL: usize = 0x014;
const R_DRIVER_FEATURES: usize = 0x020;
const R_DRIVER_FEATURES_SEL: usize = 0x024;
const R_QUEUE_SEL: usize = 0x030;
const R_QUEUE_NUM_MAX: usize = 0x034;
const R_QUEUE_NUM: usize = 0x038;
const R_QUEUE_READY: usize = 0x044;
const R_QUEUE_NOTIFY: usize = 0x050;
const R_STATUS: usize = 0x070;
const R_QUEUE_DESC_LOW: usize = 0x080;
const R_QUEUE_DESC_HIGH: usize = 0x084;
const R_QUEUE_DRIVER_LOW: usize = 0x090;
const R_QUEUE_DRIVER_HIGH: usize = 0x094;
const R_QUEUE_DEVICE_LOW: usize = 0x0a0;
const R_QUEUE_DEVICE_HIGH: usize = 0x0a4;

const MAGIC: u32 = 0x7472_6976; // "virt"
const DEV_CONSOLE: u32 = 3;

const S_ACK: u32 = 1;
const S_DRIVER: u32 = 2;
const S_DRIVER_OK: u32 = 4;
const S_FEATURES_OK: u32 = 8;
const F_VERSION_1: u32 = 32; // high word bit 0

const VRING_DESC_F_WRITE: u16 = 2;
const QSIZE: usize = 4;
const FRAME_CAP: usize = 64;
const HEADER_LEN: usize = 8;
const HELLO_LEN: usize = 16;
const MAX_HOST_NONCES: usize = 8;

const FRAME_MAGIC: u32 = 0x4e4f_4341; // "ACON" little-endian
const FRAME_VERSION: u8 = 1;
const KIND_HELLO: u8 = 1;
const KIND_CHALLENGE: u8 = 2;
const KIND_ERROR: u8 = 3;

#[repr(C)]
#[derive(Clone, Copy)]
struct VqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
struct VqAvail {
    flags: u16,
    idx: u16,
    ring: [u16; QSIZE],
    used_event: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VqUsedElem {
    id: u32,
    len: u32,
}

#[repr(C)]
struct VqUsed {
    flags: u16,
    idx: u16,
    ring: [VqUsedElem; QSIZE],
    avail_event: u16,
}

#[repr(C, align(4096))]
struct Queue {
    desc: [VqDesc; QSIZE],
    avail: VqAvail,
    used: VqUsed,
}

#[repr(C, align(4096))]
struct ConsoleScratch {
    rxq: Queue,
    txq: Queue,
    rx_buf: [[u8; FRAME_CAP]; QSIZE],
    tx_buf: [u8; FRAME_CAP],
}

static mut CONSOLE_SCRATCH: ConsoleScratch = unsafe { core::mem::zeroed() };

struct ConsoleState {
    base: usize,
    up: bool,
    rx_used: u16,
    tx_used: u16,
    host_seen: [[u8; HELLO_LEN]; MAX_HOST_NONCES],
    host_seen_len: usize,
    chal_seen: [[u8; HELLO_LEN]; MAX_HOST_NONCES],
    chal_seen_len: usize,
}

static mut STATE: ConsoleState = ConsoleState {
    base: 0,
    up: false,
    rx_used: 0,
    tx_used: 0,
    host_seen: [[0; HELLO_LEN]; MAX_HOST_NONCES],
    host_seen_len: 0,
    chal_seen: [[0; HELLO_LEN]; MAX_HOST_NONCES],
    chal_seen_len: 0,
};

#[inline]
fn mb() {
    unsafe { core::arch::asm!("dsb sy", options(nostack)) };
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[inline]
fn rd(base: usize, off: usize) -> u32 {
    unsafe { core::ptr::read_volatile((base + off) as *const u32) }
}

#[inline]
fn wr(base: usize, off: usize, val: u32) {
    unsafe { core::ptr::write_volatile((base + off) as *mut u32, val) };
}

fn find_device() -> Option<usize> {
    for slot in 0..MMIO_SLOTS {
        let base = MMIO_BASE + slot * MMIO_STRIDE;
        if rd(base, R_MAGIC) == MAGIC && rd(base, R_DEVICE_ID) == DEV_CONSOLE {
            return Some(base);
        }
    }
    None
}

fn setup_queue(base: usize, sel: u32, q: *mut Queue) -> bool {
    wr(base, R_QUEUE_SEL, sel);
    if rd(base, R_QUEUE_READY) != 0 {
        return false;
    }
    let max = rd(base, R_QUEUE_NUM_MAX);
    if max == 0 || (max as usize) < QSIZE {
        return false;
    }
    wr(base, R_QUEUE_NUM, QSIZE as u32);
    let desc = unsafe { addr_of_mut!((*q).desc) } as u64;
    let avail = unsafe { addr_of_mut!((*q).avail) } as u64;
    let used = unsafe { addr_of_mut!((*q).used) } as u64;
    wr(base, R_QUEUE_DESC_LOW, desc as u32);
    wr(base, R_QUEUE_DESC_HIGH, (desc >> 32) as u32);
    wr(base, R_QUEUE_DRIVER_LOW, avail as u32);
    wr(base, R_QUEUE_DRIVER_HIGH, (avail >> 32) as u32);
    wr(base, R_QUEUE_DEVICE_LOW, used as u32);
    wr(base, R_QUEUE_DEVICE_HIGH, (used >> 32) as u32);
    mb();
    wr(base, R_QUEUE_READY, 1);
    true
}

fn post_rx(i: usize) {
    unsafe {
        let sc = addr_of_mut!(CONSOLE_SCRATCH);
        let q = addr_of_mut!((*sc).rxq);
        let buf = addr_of_mut!((*sc).rx_buf[i]) as *mut u8 as u64;
        (*q).desc[i] = VqDesc {
            addr: buf,
            len: FRAME_CAP as u32,
            flags: VRING_DESC_F_WRITE,
            next: 0,
        };
        let idx = core::ptr::read_volatile(addr_of_mut!((*q).avail.idx));
        let slot = (idx as usize) % QSIZE;
        core::ptr::write_volatile(addr_of_mut!((*q).avail.ring[slot]), i as u16);
        mb();
        core::ptr::write_volatile(addr_of_mut!((*q).avail.idx), idx.wrapping_add(1));
        mb();
    }
    let base = unsafe { STATE.base };
    wr(base, R_QUEUE_NOTIFY, 0);
}

fn try_recv(out: &mut [u8; FRAME_CAP]) -> Option<usize> {
    unsafe {
        let q = addr_of_mut!((*addr_of_mut!(CONSOLE_SCRATCH)).rxq);
        let used = core::ptr::read_volatile(addr_of_mut!((*q).used.idx));
        if used == STATE.rx_used {
            return None;
        }
        let slot = (STATE.rx_used as usize) % QSIZE;
        let elem = core::ptr::read_volatile(addr_of_mut!((*q).used.ring[slot]));
        let id = elem.id as usize;
        let len = core::cmp::min(elem.len as usize, FRAME_CAP);
        if id >= QSIZE {
            STATE.rx_used = STATE.rx_used.wrapping_add(1);
            return None;
        }
        let src = addr_of_mut!((*addr_of_mut!(CONSOLE_SCRATCH)).rx_buf[id]) as *const u8;
        for i in 0..len {
            *out.get_unchecked_mut(i) = core::ptr::read_volatile(src.add(i));
        }
        STATE.rx_used = STATE.rx_used.wrapping_add(1);
        post_rx(id);
        Some(len)
    }
}

fn put_le16(out: &mut [u8], v: u16) {
    out[0] = v as u8;
    out[1] = (v >> 8) as u8;
}

fn put_le32(out: &mut [u8], v: u32) {
    out[..4].copy_from_slice(&v.to_le_bytes());
}

fn get_le16(inp: &[u8]) -> u16 {
    u16::from_le_bytes([inp[0], inp[1]])
}

fn get_le32(inp: &[u8]) -> u32 {
    u32::from_le_bytes([inp[0], inp[1], inp[2], inp[3]])
}

fn send_frame(kind: u8, payload: &[u8]) -> bool {
    if payload.len() > FRAME_CAP - HEADER_LEN {
        return false;
    }
    let base = unsafe { STATE.base };
    if base == 0 {
        return false;
    }
    unsafe {
        let q = addr_of_mut!((*addr_of_mut!(CONSOLE_SCRATCH)).txq);
        let buf = addr_of_mut!((*addr_of_mut!(CONSOLE_SCRATCH)).tx_buf) as *mut u8;
        for b in core::slice::from_raw_parts_mut(buf, FRAME_CAP) {
            *b = 0;
        }
        put_le32(core::slice::from_raw_parts_mut(buf, 4), FRAME_MAGIC);
        *buf.add(4) = FRAME_VERSION;
        *buf.add(5) = kind;
        put_le16(core::slice::from_raw_parts_mut(buf.add(6), 2), payload.len() as u16);
        for (i, b) in payload.iter().enumerate() {
            *buf.add(HEADER_LEN + i) = *b;
        }
        (*q).desc[0] = VqDesc {
            addr: buf as u64,
            len: (HEADER_LEN + payload.len()) as u32,
            flags: 0,
            next: 0,
        };
        let idx = core::ptr::read_volatile(addr_of_mut!((*q).avail.idx));
        let slot = (idx as usize) % QSIZE;
        core::ptr::write_volatile(addr_of_mut!((*q).avail.ring[slot]), 0);
        mb();
        core::ptr::write_volatile(addr_of_mut!((*q).avail.idx), idx.wrapping_add(1));
        mb();
        wr(base, R_QUEUE_NOTIFY, 1);
        let start = crate::timer::ticks();
        while core::ptr::read_volatile(addr_of_mut!((*q).used.idx)) == STATE.tx_used {
            if crate::timer::ticks().wrapping_sub(start) > 100 {
                return false;
            }
            core::hint::spin_loop();
        }
        STATE.tx_used = STATE.tx_used.wrapping_add(1);
    }
    true
}

fn seen(list: *const [u8; HELLO_LEN], n: usize, nonce: &[u8; HELLO_LEN]) -> bool {
    for i in 0..n {
        if unsafe { &*list.add(i) } == nonce {
            return true;
        }
    }
    false
}

fn fresh_challenge() -> Option<[u8; HELLO_LEN]> {
    unsafe {
        for _ in 0..4 {
            let key = crate::entropy::session_key();
            let nonce: [u8; HELLO_LEN] = key[..HELLO_LEN].try_into().unwrap();
            if !seen(
                core::ptr::addr_of!(STATE.chal_seen) as *const [u8; HELLO_LEN],
                STATE.chal_seen_len,
                &nonce,
            ) && STATE.chal_seen_len < MAX_HOST_NONCES
            {
                STATE.chal_seen[STATE.chal_seen_len] = nonce;
                STATE.chal_seen_len += 1;
                return Some(nonce);
            }
        }
    }
    None
}

fn handle_hello(nonce: &[u8; HELLO_LEN]) -> bool {
    unsafe {
        if seen(
            core::ptr::addr_of!(STATE.host_seen) as *const [u8; HELLO_LEN],
            STATE.host_seen_len,
            nonce,
        ) || STATE.host_seen_len >= MAX_HOST_NONCES
        {
            let _ = send_frame(KIND_ERROR, &[1]);
            println!("[console] HELLO nonce replay rejected");
            return false;
        }
        STATE.host_seen[STATE.host_seen_len] = *nonce;
        STATE.host_seen_len += 1;
    }
    let Some(chal) = fresh_challenge() else {
        let _ = send_frame(KIND_ERROR, &[2]);
        return false;
    };
    if send_frame(KIND_CHALLENGE, &chal) {
        println!("[console] HELLO accepted; CHALLENGE sent");
        true
    } else {
        false
    }
}

/// Bring up a virtio-console device if present and run two HELLO/CHALLENGE
/// exchanges, rejecting a repeated host nonce in between.
pub fn init() -> bool {
    (unsafe { STATE.up }) || (open() && handshake())
}

fn open() -> bool {
    let base = match find_device() {
        Some(b) => b,
        None => return false,
    };
    println!("[console] virtio-console at {:#x}", base);
    if !reset_device(base) {
        return false;
    }
    wr(base, R_STATUS, S_ACK);
    wr(base, R_STATUS, S_ACK | S_DRIVER);
    wr(base, R_DEVICE_FEATURES_SEL, 0);
    let dev_lo = rd(base, R_DEVICE_FEATURES);
    wr(base, R_DEVICE_FEATURES_SEL, 1);
    let dev_hi = rd(base, R_DEVICE_FEATURES);
    if dev_hi & (1 << (F_VERSION_1 - 32)) == 0 {
        println!("[console] no VERSION_1 feature; leaving device off");
        wr(base, R_STATUS, 0);
        return false;
    }
    wr(base, R_DRIVER_FEATURES_SEL, 0);
    wr(base, R_DRIVER_FEATURES, 0);
    wr(base, R_DRIVER_FEATURES_SEL, 1);
    wr(base, R_DRIVER_FEATURES, 1 << (F_VERSION_1 - 32));
    println!("[console] features={:#010x}_{:08x}", dev_hi, dev_lo);
    wr(base, R_STATUS, S_ACK | S_DRIVER | S_FEATURES_OK);
    mb();
    if rd(base, R_STATUS) & S_FEATURES_OK == 0 {
        println!("[console] FEATURES_OK rejected");
        wr(base, R_STATUS, 0x80);
        return false;
    }
    unsafe { STATE.base = base };
    let sc = addr_of_mut!(CONSOLE_SCRATCH);
    if unsafe { !setup_queue(base, 0, addr_of_mut!((*sc).rxq)) || !setup_queue(base, 1, addr_of_mut!((*sc).txq)) } {
        println!("[console] queue setup failed");
        wr(base, R_STATUS, 0x80);
        return false;
    }
    wr(base, R_STATUS, S_ACK | S_DRIVER | S_FEATURES_OK | S_DRIVER_OK);
    mb();
    unsafe {
        STATE.rx_used = 0;
        STATE.tx_used = 0;
    }
    for i in 0..QSIZE {
        post_rx(i);
    }
    true
}

#[cfg(feature = "health-experiment")]
pub fn receive_setup<const N: usize>(record: &mut [u8; N]) -> bool {
    if !open() {
        return false;
    }
    println!("[health] UNPROVISIONED");
    let start = crate::timer::ticks();
    let mut offset = 0;
    let mut chunk = crate::zeroize::Zeroizing::new([0u8; FRAME_CAP]);
    while offset < N && crate::timer::ticks().wrapping_sub(start) < 12000 {
        if let Some(n) = try_recv(&mut chunk) {
            if n > N - offset {
                break;
            }
            record[offset..offset + n].copy_from_slice(&chunk[..n]);
            offset += n;
        }
    }
    if !on_wipe() {
        return false;
    }
    let (begin, end) = scratch_range();
    crate::zeroize::bytes(unsafe { core::slice::from_raw_parts_mut(begin as *mut u8, end - begin) });
    offset == N
}

fn handshake() -> bool {
    let mut buf = [0u8; FRAME_CAP];
    let deadline = crate::timer::ticks().wrapping_add(400);
    let mut accepted = 0usize;
    while accepted < 2 && crate::timer::ticks() < deadline {
        let Some(n) = try_recv(&mut buf) else {
            core::hint::spin_loop();
            continue;
        };
        if n < HEADER_LEN || get_le32(&buf) != FRAME_MAGIC || buf[4] != FRAME_VERSION {
            let _ = send_frame(KIND_ERROR, &[2]);
            println!("[console] malformed frame rejected");
            continue;
        }
        let kind = buf[5];
        let plen = get_le16(&buf[6..8]) as usize;
        if n != HEADER_LEN + plen {
            let _ = send_frame(KIND_ERROR, &[2]);
            println!("[console] malformed frame length rejected");
            continue;
        }
        if kind == KIND_HELLO && plen == HELLO_LEN {
            let nonce: [u8; HELLO_LEN] =
                buf[HEADER_LEN..HEADER_LEN + HELLO_LEN].try_into().unwrap();
            if handle_hello(&nonce) {
                accepted += 1;
            }
        } else {
            let _ = send_frame(KIND_ERROR, &[2]);
            println!("[console] unexpected frame rejected");
        }
    }
    if accepted == 2 {
        unsafe { STATE.up = true; }
        println!("[console] handshake sequence complete ({accepted} accepted)");
        true
    } else {
        println!("[console] handshake sequence incomplete ({accepted} accepted)");
        on_wipe();
        false
    }
}

fn reset_device(base: usize) -> bool {
    crate::virtio_reset::reset(|| wr(base, R_STATUS, 0), mb, || rd(base, R_STATUS))
}

pub fn on_wipe() -> bool {
    let base = unsafe { STATE.base };
    let stopped = base == 0 || reset_device(base);
    unsafe {
        STATE.up = false;
        if stopped {
            STATE.base = 0;
        }
        STATE.rx_used = 0;
        STATE.tx_used = 0;
        STATE.host_seen_len = 0;
        STATE.chal_seen_len = 0;
        let hs = core::ptr::addr_of_mut!(STATE.host_seen) as *mut u8;
        let cs = core::ptr::addr_of_mut!(STATE.chal_seen) as *mut u8;
        let hn = core::mem::size_of::<[[u8; HELLO_LEN]; MAX_HOST_NONCES]>();
        crate::zeroize::bytes(core::slice::from_raw_parts_mut(hs, hn));
        crate::zeroize::bytes(core::slice::from_raw_parts_mut(cs, hn));
    }
    stopped
}

pub fn scratch_range() -> (usize, usize) {
    let p = core::ptr::addr_of!(CONSOLE_SCRATCH) as usize;
    (p, p + core::mem::size_of::<ConsoleScratch>())
}
