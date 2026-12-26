//! A from-scratch virtio-net driver and a minimal network stack: Ethernet, ARP,
//! IPv4, ICMP, and now the transport and resolver layers an agent needs to pull
//! real bytes off the internet into the amnesic session: UDP, a DNS resolver, a
//! one-shot TCP client, and an HTTP/1.1 client behind the `fetch` command.
//!
//! The device is a modern (version 2) virtio-mmio virtio-net NIC on the QEMU
//! `virt` machine, attached with `-netdev user,... -device virtio-net-device`.
//! The driver brings the device up (reset, feature negotiation for VERSION_1 and
//! MAC, split virtqueues), then the stack does real request/response round trips
//! over QEMU's user-mode network.
//!
//! All of it is gated by CAP_NET, which is off by default and revocable, so the
//! trace-free posture holds unless a session explicitly asks for the network.
//!
//! Amnesia: every network buffer, including the virtio DMA rings, the per-frame
//! receive scratch, and the fetched HTTP body, lives in the reserved `netbuf`
//! region (see `mem::netbuf_region_range`). A `wipe` scrubs that whole region, so
//! fetched bytes never survive a teardown. Pure header build/parse/checksum and
//! the DNS/HTTP wire logic live in `proto.rs` and are unit-tested on the host.
//!
//! Zero external crates. Polling only (no NIC IRQ). Cache maintenance is elided
//! because QEMU TCG has no cache between the CPU and the emulated DMA; barriers
//! order the ring updates. Limits: one TCP connection at a time, HTTP/1.1 only,
//! and no congestion control.

use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{compiler_fence, Ordering};

use alloc::string::String;
use alloc::format;

use crate::proto::{self, DnsResult};
use crate::tls::{self, TrafficKeys};
use crate::vault::MAX_VAL;
use crate::{
    certchain, ecdsa_p256, ecdsa_p384, ed25519, entropy, mem, print, println, rsa, rtc, x25519,
    x509, zeroize,
};

mod http;
#[cfg(feature = "health-experiment")]
pub(crate) mod health;

// virtio-mmio on QEMU virt: 32 slots, 0x200 bytes apart, from 0x0a00_0000.
const MMIO_BASE: usize = 0x0a00_0000;
const MMIO_STRIDE: usize = 0x200;
const MMIO_SLOTS: usize = 32;

// Register offsets.
const R_MAGIC: usize = 0x000;
const R_VERSION: usize = 0x004;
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
const R_CONFIG: usize = 0x100;

const MAGIC: u32 = 0x7472_6976; // "virt"
const DEV_NET: u32 = 1;

// Status bits.
const S_ACK: u32 = 1;
const S_DRIVER: u32 = 2;
const S_DRIVER_OK: u32 = 4;
const S_FEATURES_OK: u32 = 8;

// Feature bits.
const F_NET_MAC: u32 = 5; // low word
const F_VERSION_1: u32 = 32; // high word bit 0

// Virtqueue descriptor flag: device-writable (used for receive buffers).
const VRING_DESC_F_WRITE: u16 = 2;

const QSIZE: usize = 8;
const BUF_SIZE: usize = 2048;
const NET_HDR_LEN: usize = 12; // modern virtio_net_hdr

const RX_SCRATCH: usize = 2048; // one received frame at a time
const BODY_MAX: usize = 32768; // fetched HTTP response cap (headers + body)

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
struct Buf([u8; BUF_SIZE]);

// TLS working-memory sizes. A TLS 1.3 record ciphertext is at most 2^14+256
// bytes; the stream reassembly and handshake-flight buffers must hold at least
// one such record plus a server's full handshake flight (cert chain included).
const TLS_STREAM_MAX: usize = 34816;
const TLS_HS_MAX: usize = 16384;
const TLS_REC_MAX: usize = 5 + 16384 + 256;
const TLS_SUBJECT_MAX: usize = 128;
// A DER RSAPublicKey for keys up to RSA-4096 fits comfortably here.
const TLS_RSA_KEY_MAX: usize = 560;

/// The certificate-validation level Aurora actually reached on a connection.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CertLevel {
    /// Full authentication: the presented certificate chain verified to an
    /// embedded trusted root, the CertificateVerify signature verified against the
    /// leaf public key (binding the handshake to that key), and the requested host
    /// name matched the leaf. This is the only level a plain `https://` fetch of a
    /// trusted server reaches.
    Authenticated,
    /// The encrypted channel was established and the leaf certificate parsed, but
    /// the chain did not anchor to an embedded root, or the leaf's signature scheme
    /// is one Aurora does not yet verify (e.g. RSA). The leaf binding to a trusted
    /// issuer was not proven. Documented, never overclaimed. Reached only on the
    /// best-effort live path; a plain `https://` fetch rejects instead.
    EncryptedUnverified,
    /// An explicit insecure mode (`-k`) used for the deterministic local self-test
    /// against a self-signed server: the full handshake and record layer still run,
    /// but chain, name, and leaf-binding failures are not fatal.
    InsecurePinned,
}

/// All TLS session working memory, resident in the wiped `netbuf` region so a
/// wipe scrubs the x25519 private key, every traffic key, and the transcript.
/// The decrypted application plaintext lands in `NetScratch::body`, also wiped.
#[repr(C, align(4096))]
struct TlsSession {
    priv_key: [u8; 32],
    client_random: [u8; 32],
    session_id: [u8; 32],
    server_pub: [u8; 32],
    ks: tls::KeySchedule,
    hs_order: tls::ServerHandshakeOrder,
    c_hs_secret: [u8; 32],
    s_hs_secret: [u8; 32],
    c_hs: TrafficKeys,
    s_hs: TrafficKeys,
    c_ap: TrafficKeys,
    s_ap: TrafficKeys,
    transcript: tls::Transcript,
    // Leaf-certificate facts captured while processing the handshake, used to
    // verify CertificateVerify and to report the validation level.
    leaf_pub: [u8; 32],              // Ed25519 leaf public key
    leaf_ec: [u8; 65],               // EC P-256 leaf public key (SEC1 uncompressed point)
    leaf_ec384: [u8; 97],            // EC P-384 leaf public key (SEC1 uncompressed point)
    leaf_rsa: [u8; TLS_RSA_KEY_MAX], // RSA leaf public key (DER RSAPublicKey)
    leaf_rsa_len: usize,
    leaf_alg: u8,        // 0 ed25519, 1 ec-p256, 2 rsa, 4 ec-p384, 3 other
    th_cert: [u8; 32],   // transcript hash through the Certificate message
    name_ok: bool,       // requested host matched the leaf SAN/CN
    chain_ok: bool,      // presented chain verified to an embedded trusted root
    leaf_verified: bool, // CertificateVerify signature verified against the leaf
    cipher_suite: u16,
    group: u16,
    sig_scheme: u16,
    level: CertLevel,
    subject: [u8; TLS_SUBJECT_MAX],
    subject_len: usize,
}

#[repr(C, align(4096))]
struct TlsScratch {
    session: TlsSession,
    stream: [u8; TLS_STREAM_MAX],
    hs_buf: [u8; TLS_HS_MAX],
    rec: [u8; TLS_REC_MAX],
}

/// All network buffers, laid out in the reserved `netbuf` region so a wipe scrubs
/// them whole. Never a `static`: it is accessed through the fixed region address
/// so no fetched byte ever lands in memory the wipe does not cover.
#[repr(C, align(4096))]
struct NetScratch {
    rxq: Queue,
    txq: Queue,
    rx_bufs: [Buf; QSIZE],
    tx_buf: Buf,
    rx_scratch: [u8; RX_SCRATCH],
    body: [u8; BODY_MAX],
    tls: TlsScratch,
}

/// Raw pointer to the network scratch at the base of the reserved region.
#[inline]
fn nb() -> *mut NetScratch {
    mem::netbuf_region_range().0 as *mut NetScratch
}

struct NetState {
    base: usize,
    mac: [u8; 6],
    up: bool,
    rx_used_seen: u16,
    tx_used_seen: u16,
    tx_avail: u16,
}

static mut NET: NetState = NetState {
    base: 0,
    mac: [0; 6],
    up: false,
    rx_used_seen: 0,
    tx_used_seen: 0,
    tx_avail: 0,
};

// Static network identity on QEMU user-net (SLIRP).
const OUR_IP: [u8; 4] = [10, 0, 2, 15];
const GW_IP: [u8; 4] = [10, 0, 2, 2];
// QEMU user-net built-in DNS. Overridable by `resolve <name> <ns-ip>`.
const DEFAULT_NS: [u8; 4] = [10, 0, 2, 3];

#[inline]
fn mb() {
    unsafe { core::arch::asm!("dsb sy", options(nostack)) };
    compiler_fence(Ordering::SeqCst);
}

#[inline]
fn rd(base: usize, off: usize) -> u32 {
    unsafe { core::ptr::read_volatile((base + off) as *const u32) }
}

#[inline]
fn wr(base: usize, off: usize, val: u32) {
    unsafe { core::ptr::write_volatile((base + off) as *mut u32, val) };
}

/// Scan the virtio-mmio slots for a virtio-net device.
fn find_device() -> Option<usize> {
    // The virt MMIO slots fall in ordinary RAM on BCM2711.
    if cfg!(feature = "raspi4") {
        return None;
    }
    for slot in 0..MMIO_SLOTS {
        let base = MMIO_BASE + slot * MMIO_STRIDE;
        if rd(base, R_MAGIC) == MAGIC && rd(base, R_DEVICE_ID) == DEV_NET {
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
    let desc = unsafe { addr_of!((*q).desc) } as u64;
    let avail = unsafe { addr_of!((*q).avail) } as u64;
    let used = unsafe { addr_of!((*q).used) } as u64;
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

/// Add an RX buffer index to the receive queue's available ring.
fn rx_post(base: usize, i: usize) {
    unsafe {
        let q = addr_of_mut!((*nb()).rxq);
        let buf = addr_of!((*nb()).rx_bufs[i]) as u64;
        (*q).desc[i] = VqDesc {
            addr: buf,
            len: BUF_SIZE as u32,
            flags: VRING_DESC_F_WRITE,
            next: 0,
        };
        let idx = core::ptr::read_volatile(addr_of!((*q).avail.idx));
        let slot = (idx as usize) % QSIZE;
        core::ptr::write_volatile(addr_of_mut!((*q).avail.ring[slot]), i as u16);
        mb();
        core::ptr::write_volatile(addr_of_mut!((*q).avail.idx), idx.wrapping_add(1));
        mb();
    }
    wr(base, R_QUEUE_NOTIFY, 0);
}

/// Bring the NIC up: reset, negotiate features, set up the two virtqueues, and
/// post all receive buffers. Returns false if no device or negotiation failed.
pub fn init() -> bool {
    if unsafe { *addr_of!(NET.up) } {
        return true;
    }
    // The scratch struct must fit in the reserved region.
    let (rs, re) = mem::netbuf_region_range();
    if core::mem::size_of::<NetScratch>() > re - rs {
        println!("[net] netbuf region too small for scratch, aborting");
        return false;
    }
    let base = match find_device() {
        Some(b) => b,
        None => {
            println!("[net] no virtio-net device found");
            return false;
        }
    };
    let version = rd(base, R_VERSION);
    println!("[net] virtio-net at {:#x} (mmio version {})", base, version);

    // Reset and start the handshake.
    wr(base, R_STATUS, 0);
    mb();
    wr(base, R_STATUS, S_ACK);
    wr(base, R_STATUS, S_ACK | S_DRIVER);

    // Read device features (low and high 32 bits).
    wr(base, R_DEVICE_FEATURES_SEL, 0);
    let dev_lo = rd(base, R_DEVICE_FEATURES);
    wr(base, R_DEVICE_FEATURES_SEL, 1);
    let dev_hi = rd(base, R_DEVICE_FEATURES);

    let want_mac = dev_lo & (1 << F_NET_MAC) != 0;
    let have_v1 = dev_hi & (1 << (F_VERSION_1 - 32)) != 0;
    if !have_v1 {
        println!("[net] device does not offer VIRTIO_F_VERSION_1, aborting");
        wr(base, R_STATUS, 0x80); // FAILED
        return false;
    }
    // Negotiate exactly VERSION_1 (+ MAC if offered): no offloads we cannot do.
    let drv_lo = if want_mac { 1 << F_NET_MAC } else { 0 };
    let drv_hi = 1 << (F_VERSION_1 - 32);
    wr(base, R_DRIVER_FEATURES_SEL, 0);
    wr(base, R_DRIVER_FEATURES, drv_lo);
    wr(base, R_DRIVER_FEATURES_SEL, 1);
    wr(base, R_DRIVER_FEATURES, drv_hi);
    println!(
        "[net] features: device={:#010x}_{:08x}, negotiated VERSION_1{}",
        dev_hi,
        dev_lo,
        if want_mac { "+MAC" } else { "" }
    );

    wr(base, R_STATUS, S_ACK | S_DRIVER | S_FEATURES_OK);
    mb();
    if rd(base, R_STATUS) & S_FEATURES_OK == 0 {
        println!("[net] FEATURES_OK rejected by device");
        wr(base, R_STATUS, 0x80);
        return false;
    }

    let (rxq_ptr, txq_ptr) = unsafe { (addr_of_mut!((*nb()).rxq), addr_of_mut!((*nb()).txq)) };
    if !setup_queue(base, 0, rxq_ptr) || !setup_queue(base, 1, txq_ptr) {
        println!("[net] virtqueue setup failed");
        return false;
    }

    // Read the MAC from config space if negotiated.
    let mut mac = [0u8; 6];
    if want_mac {
        for (i, m) in mac.iter_mut().enumerate() {
            *m = unsafe { core::ptr::read_volatile((base + R_CONFIG + i) as *const u8) };
        }
    }

    wr(
        base,
        R_STATUS,
        S_ACK | S_DRIVER | S_FEATURES_OK | S_DRIVER_OK,
    );
    mb();

    unsafe {
        NET.base = base;
        NET.mac = mac;
        NET.up = true;
        NET.rx_used_seen = 0;
        NET.tx_used_seen = 0;
        NET.tx_avail = 0;
    }

    // Post all receive buffers.
    for i in 0..QSIZE {
        rx_post(base, i);
    }

    println!(
        "[net] up: MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, IP {}.{}.{}.{}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], OUR_IP[0], OUR_IP[1], OUR_IP[2], OUR_IP[3]
    );
    true
}

/// Reset the driver's "up" flag. Called by `wipe`, which zeroes the netbuf region
/// (including the DMA rings), so the next network use re-initializes the device
/// from scratch instead of trusting stale, now-zeroed rings.
pub fn on_wipe() {
    let base = unsafe { NET.base };
    unsafe {
        NET.up = false;
        NET.base = 0;
        // Reset the device before its descriptor rings / buffers are scrubbed so
        // it cannot continue DMA writes into memory that is about to be wiped.
        if base != 0 {
            core::ptr::write_volatile((base + R_STATUS) as *mut u32, 0);
        }
    }
}

/// Transmit one Ethernet frame (already including dst/src MAC + ethertype).
fn send_frame(frame: &[u8]) {
    let base = unsafe { NET.base };
    unsafe {
        let tx = addr_of_mut!((*nb()).txq);
        let buf = addr_of_mut!((*nb()).tx_buf.0) as *mut u8;
        // 12-byte virtio-net header of zeros, then the frame.
        for i in 0..NET_HDR_LEN {
            core::ptr::write_volatile(buf.add(i), 0);
        }
        for (i, &b) in frame.iter().enumerate() {
            core::ptr::write_volatile(buf.add(NET_HDR_LEN + i), b);
        }
        (*tx).desc[0] = VqDesc {
            addr: buf as u64,
            len: (NET_HDR_LEN + frame.len()) as u32,
            flags: 0,
            next: 0,
        };
        let idx = core::ptr::read_volatile(addr_of!((*tx).avail.idx));
        let slot = (idx as usize) % QSIZE;
        core::ptr::write_volatile(addr_of_mut!((*tx).avail.ring[slot]), 0u16);
        mb();
        core::ptr::write_volatile(addr_of_mut!((*tx).avail.idx), idx.wrapping_add(1));
        mb();
    }
    wr(base, R_QUEUE_NOTIFY, 1);
}

/// Poll for one received frame into `out`, returning the frame length (excluding
/// the virtio-net header) or None after a bounded spin.
fn recv_frame(out: &mut [u8]) -> Option<usize> {
    let base = unsafe { NET.base };
    for _ in 0..20_000_000u64 {
        unsafe {
            let rx = addr_of_mut!((*nb()).rxq);
            let used_idx = core::ptr::read_volatile(addr_of!((*rx).used.idx));
            let seen = NET.rx_used_seen;
            if used_idx != seen {
                let slot = (seen as usize) % QSIZE;
                let elem = core::ptr::read_volatile(addr_of!((*rx).used.ring[slot]));
                let id = elem.id as usize % QSIZE;
                let total = elem.len as usize;
                let frame_len = total.saturating_sub(NET_HDR_LEN);
                let src = addr_of!((*nb()).rx_bufs[id].0) as *const u8;
                let n =
                    core::cmp::min(frame_len, out.len()).min(BUF_SIZE.saturating_sub(NET_HDR_LEN));
                for (i, o) in out.iter_mut().take(n).enumerate() {
                    *o = core::ptr::read_volatile(src.add(NET_HDR_LEN + i));
                }
                NET.rx_used_seen = seen.wrapping_add(1);
                // Re-post this buffer.
                rx_post(base, id);
                return Some(n);
            }
        }
        core::hint::spin_loop();
    }
    None
}

// --- Ethernet / ARP / IPv4 / ICMP -------------------------------------------

const ET_ARP: u16 = 0x0806;
const ET_IPV4: u16 = 0x0800;
const BROADCAST: [u8; 6] = [0xff; 6];

fn our_mac() -> [u8; 6] {
    unsafe { NET.mac }
}

#[inline]
fn cntpct() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, cntpct_el0", out(reg) v, options(nomem, nostack)) };
    v
}

/// The ARM generic-timer frequency in Hz: cntpct ticks per second. Used to turn
/// the wall-clock receive deadline (in seconds) into an absolute tick count.
#[inline]
fn cntfrq() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) v, options(nomem, nostack)) };
    v
}

// A single fetch operation gets a generous absolute wall-clock deadline and a
// total wire-bytes cap. Both sit far above a real fetch (which completes in well
// under a second and a few tens of KB), so legitimate traffic never sees them,
// but a slowloris peer that dribbles bytes to keep the per-record idle counters
// from tripping, or floods bytes that never complete a record, aborts promptly.
const RECV_DEADLINE_SECS: u64 = 15;
const RECV_MAX_BYTES: usize = 4 * 1024 * 1024;

// The control-plane resolvers (DNS over UDP, ARP, ICMP echo) complete in tens of
// milliseconds against a live peer, so they get a tighter few-second absolute
// deadline than the multi-second fetch budget. It is the same RecvBudget
// discipline on the same generic-timer clock: the deadline is ABSOLUTE for the
// operation and a byte arriving never resets it, so a resolver or L2 peer that
// never answers, answers slowly, or floods frames cannot run the loop past it.
const RESOLVE_DEADLINE_SECS: u64 = 4;

/// Start a fresh total receive budget for one fetch operation, anchored to the
/// current generic-timer tick.
fn new_recv_budget() -> proto::RecvBudget {
    let deadline = cntfrq().saturating_mul(RECV_DEADLINE_SECS);
    proto::RecvBudget::new(cntpct(), deadline, RECV_MAX_BYTES)
}

/// Start a fresh absolute receive budget for one control-plane resolver operation
/// (DNS/ARP/ICMP), anchored to the current generic-timer tick.
fn new_resolve_budget() -> proto::RecvBudget {
    let deadline = cntfrq().saturating_mul(RESOLVE_DEADLINE_SECS);
    proto::RecvBudget::new(cntpct(), deadline, RECV_MAX_BYTES)
}

fn in_our_subnet(ip: [u8; 4]) -> bool {
    ip[0] == OUR_IP[0] && ip[1] == OUR_IP[1] && ip[2] == OUR_IP[2]
}

/// Send an ARP request for `ip` and wait for the reply, returning its MAC. A
/// genuine TX+RX round trip through the virtual network.
fn arp_resolve(ip: [u8; 4]) -> Option<[u8; 6]> {
    let mac = our_mac();
    let mut f = [0u8; 42];
    f[0..6].copy_from_slice(&BROADCAST);
    f[6..12].copy_from_slice(&mac);
    f[12..14].copy_from_slice(&ET_ARP.to_be_bytes());
    f[14..16].copy_from_slice(&1u16.to_be_bytes()); // htype ethernet
    f[16..18].copy_from_slice(&ET_IPV4.to_be_bytes()); // ptype IPv4
    f[18] = 6; // hlen
    f[19] = 4; // plen
    f[20..22].copy_from_slice(&1u16.to_be_bytes()); // op request
    f[22..28].copy_from_slice(&mac);
    f[28..32].copy_from_slice(&OUR_IP);
    f[32..38].copy_from_slice(&[0u8; 6]);
    f[38..42].copy_from_slice(&ip);
    send_frame(&f);

    // Absolute per-operation deadline: the small poll cap is the inner bound, but
    // a peer that floods non-matching frames (each looking like progress) cannot
    // keep the loop spinning past the deadline, checked every iteration.
    let mut budget = new_resolve_budget();
    let mut buf = [0u8; BUF_SIZE];
    for _ in 0..8 {
        if budget.over_budget(cntpct()) {
            return None;
        }
        let n = recv_frame(&mut buf)?;
        budget.charge(n);
        if n >= 42 {
            let et = u16::from_be_bytes([buf[12], buf[13]]);
            let op = u16::from_be_bytes([buf[20], buf[21]]);
            if et == ET_ARP && op == 2 && buf[28..32] == ip {
                let mut m = [0u8; 6];
                m.copy_from_slice(&buf[22..28]);
                return Some(m);
            }
        }
    }
    None
}

/// Resolve the layer-2 next hop for `dst_ip`: the host itself if it is on our
/// subnet, otherwise the gateway.
fn next_hop_mac(dst_ip: [u8; 4]) -> Option<[u8; 6]> {
    let target = if in_our_subnet(dst_ip) { dst_ip } else { GW_IP };
    arp_resolve(target)
}

fn ip_checksum(data: &[u8]) -> u16 {
    proto::ipv4_checksum(data)
}

/// Send one IPv4 packet carrying `payload` (a UDP or TCP segment) to `dst_ip` via
/// `dst_mac`. The don't-fragment flag is set so responses come back as transport
/// segments, never IP fragments.
fn send_ipv4(dst_mac: [u8; 6], dst_ip: [u8; 4], protocol: u8, payload: &[u8]) -> bool {
    let mac = our_mac();
    let ip_total = 20 + payload.len();
    let frame_len = 14 + ip_total;
    let mut f = [0u8; 14 + 20 + 1500];
    if frame_len > f.len() {
        return false;
    }
    f[0..6].copy_from_slice(&dst_mac);
    f[6..12].copy_from_slice(&mac);
    f[12..14].copy_from_slice(&ET_IPV4.to_be_bytes());
    f[14] = 0x45; // version 4, IHL 5
    f[15] = 0;
    f[16..18].copy_from_slice(&(ip_total as u16).to_be_bytes());
    f[18..20].copy_from_slice(&0u16.to_be_bytes()); // id
    f[20..22].copy_from_slice(&0x4000u16.to_be_bytes()); // don't fragment
    f[22] = 64; // TTL
    f[23] = protocol;
    f[26..30].copy_from_slice(&OUR_IP);
    f[30..34].copy_from_slice(&dst_ip);
    let c = ip_checksum(&f[14..34]);
    f[24..26].copy_from_slice(&c.to_be_bytes());
    f[34..34 + payload.len()].copy_from_slice(payload);
    send_frame(&f[..frame_len]);
    true
}

/// Send an ICMP echo request carrying `token` to the gateway and wait for the
/// echo reply, returning the echoed token bytes.
fn icmp_echo(gw: [u8; 6], token: &[u8]) -> Option<[u8; 16]> {
    let mac = our_mac();
    let payload_len = core::cmp::min(token.len(), 16);
    let icmp_len = 8 + payload_len;
    let ip_total = 20 + icmp_len;
    let frame_len = 14 + ip_total;

    let mut f = [0u8; 14 + 20 + 8 + 16];
    f[0..6].copy_from_slice(&gw);
    f[6..12].copy_from_slice(&mac);
    f[12..14].copy_from_slice(&ET_IPV4.to_be_bytes());
    f[14] = 0x45;
    f[15] = 0;
    f[16..18].copy_from_slice(&(ip_total as u16).to_be_bytes());
    f[18..20].copy_from_slice(&0x1234u16.to_be_bytes());
    f[20..22].copy_from_slice(&0u16.to_be_bytes());
    f[22] = 64;
    f[23] = 1; // ICMP
    f[26..30].copy_from_slice(&OUR_IP);
    f[30..34].copy_from_slice(&GW_IP);
    let ipcsum = ip_checksum(&f[14..34]);
    f[24..26].copy_from_slice(&ipcsum.to_be_bytes());
    let icmp = 34;
    f[icmp] = 8; // echo request
    f[icmp + 1] = 0;
    f[icmp + 4..icmp + 6].copy_from_slice(&0xABCDu16.to_be_bytes());
    f[icmp + 6..icmp + 8].copy_from_slice(&1u16.to_be_bytes());
    f[icmp + 8..icmp + 8 + payload_len].copy_from_slice(&token[..payload_len]);
    let icmpcsum = ip_checksum(&f[icmp..icmp + icmp_len]);
    f[icmp + 2..icmp + 4].copy_from_slice(&icmpcsum.to_be_bytes());

    send_frame(&f[..frame_len]);

    // Absolute per-operation deadline, same discipline as DNS/ARP: the poll cap is
    // the inner bound, the deadline the ceiling, checked every iteration.
    let mut budget = new_resolve_budget();
    let mut buf = [0u8; BUF_SIZE];
    for _ in 0..8 {
        if budget.over_budget(cntpct()) {
            return None;
        }
        let n = recv_frame(&mut buf)?;
        budget.charge(n);
        if n < 14 + 20 {
            continue;
        }
        let et = u16::from_be_bytes([buf[12], buf[13]]);
        if et != ET_IPV4 || buf[23] != 1 || buf[14] >> 4 != 4 {
            continue;
        }
        let ihl = ((buf[14] & 0x0f) as usize) * 4;
        let ip_total = u16::from_be_bytes([buf[16], buf[17]]) as usize;
        if ihl < 20 || n < 14 + ihl || ip_total < ihl + 8 + payload_len
            || 14 + ip_total > n
            || ip_total != ihl + 8 + payload_len
            || buf[26..30] != GW_IP
            || buf[30..34] != OUR_IP
            || proto::ipv4_checksum(&buf[14..14 + ihl]) != 0
        {
            continue;
        }
        let icmp = 14 + ihl;
        if buf[icmp] != 0 || buf[icmp + 1] != 0
            || u16::from_be_bytes([buf[icmp + 4], buf[icmp + 5]]) != 0xABCD
            || u16::from_be_bytes([buf[icmp + 6], buf[icmp + 7]]) != 1
            || proto::ipv4_checksum(&buf[icmp..icmp + 8 + payload_len]) != 0
            || buf[icmp + 8..icmp + 8 + payload_len] != token[..payload_len]
        {
            continue;
        }
        let mut echoed = [0u8; 16];
        echoed[..payload_len].copy_from_slice(&buf[icmp + 8..icmp + 8 + payload_len]);
        return Some(echoed);
    }
    None
}

// --- UDP / DNS ---------------------------------------------------------------

/// A fresh 16-bit value for DNS ids/ports from the session entropy source (RNDR
/// when present; the documented timer-jitter fallback otherwise).
fn rand16() -> u16 {
    let k = entropy::session_key();
    u16::from_be_bytes([k[0], k[1]])
}

fn rand32() -> u32 {
    let k = entropy::session_key();
    u32::from_be_bytes([k[0], k[1], k[2], k[3]])
}

/// Resolve `name`'s A record via the DNS server `ns_ip` over UDP. Returns the
/// IPv4 address, or None on timeout or no address. The response lands in the
/// wiped netbuf region.
pub fn resolve(name: &str, ns_ip: [u8; 4], ns_port: u16) -> Option<[u8; 4]> {
    if !init() {
        return None;
    }
    let ns_mac = next_hop_mac(ns_ip)?;
    let id = rand16();
    let src_port = 0xC000 | (rand16() & 0x0fff);

    let mut query = [0u8; 512];
    let qlen = proto::build_dns_query(id, name, &mut query)?;
    let mut udp = [0u8; 600];
    let ulen = proto::build_udp(OUR_IP, ns_ip, src_port, ns_port, &query[..qlen], &mut udp)?;

    // One absolute per-operation deadline governs the whole resolve: retransmits
    // continue only while it holds, and it is re-checked before every poll. The
    // 16-frame inner loop is kept as the small poll cap (inner bound). A
    // nameserver that never answers, answers slowly, or floods non-matching frames
    // therefore cannot run the loop past the deadline; it returns a clean error.
    let mut budget = new_resolve_budget();
    loop {
        if budget.over_budget(cntpct()) {
            println!("[dns] no response within deadline");
            return None;
        }
        send_ipv4(ns_mac, ns_ip, proto::IP_PROTO_UDP, &udp[..ulen]);
        // Wait for a matching UDP response from the nameserver.
        for _ in 0..16 {
            if budget.over_budget(cntpct()) {
                println!("[dns] no response within deadline");
                return None;
            }
            let rx: &mut [u8] = unsafe { &mut (*nb()).rx_scratch };
            let n = match recv_frame(rx) {
                Some(n) => n,
                None => break, // timeout: retransmit the query
            };
            budget.charge(n);
            if n < 34 || u16::from_be_bytes([rx[12], rx[13]]) != ET_IPV4 {
                continue;
            }
            if rx[23] != proto::IP_PROTO_UDP || rx[26..30] != ns_ip {
                continue;
            }
            if rx[30..34] != OUR_IP {
                continue;
            }
            let ihl = ((rx[14] & 0x0f) as usize) * 4;
            let ip_total = u16::from_be_bytes([rx[16], rx[17]]) as usize;
            let off = 14 + ihl;
            let end = 14 + ip_total;
            if ihl < 20 || end > n || off + 8 > end {
                continue;
            }
            if proto::ipv4_checksum(&rx[14..off]) != 0 {
                continue;
            }
            let src_ip = [rx[26], rx[27], rx[28], rx[29]];
            let dst_ip = [rx[30], rx[31], rx[32], rx[33]];
            if rx[off + 6..off + 8] != [0, 0]
                && proto::transport_checksum(src_ip, dst_ip, proto::IP_PROTO_UDP, &rx[off..end]) != 0
            {
                continue;
            }
            let (sp, dp, poff, plen) = match proto::parse_udp(&rx[off..end]) {
                Some(x) => x,
                None => continue,
            };
            if sp != ns_port || dp != src_port {
                continue;
            }
            let ds = off + poff;
            match proto::parse_dns_response(&rx[ds..ds + plen], id, name) {
                DnsResult::Ipv4(ip) => return Some(ip),
                DnsResult::NoAddress => return None,
                DnsResult::Invalid => continue,
            }
        }
    }
}

// --- TCP one-shot client -----------------------------------------------------

/// State for one active outbound TCP connection.
struct Tcp {
    dst_ip: [u8; 4],
    dst_mac: [u8; 6],
    dst_port: u16,
    src_port: u16,
    snd_nxt: u32,
    rcv_nxt: u32,
}

const TCP_WINDOW: u16 = 32768;
const MAX_FRAMES_PER_POLL: usize = 24;

fn tcp_send(t: &Tcp, flags: u8, payload: &[u8]) -> bool {
    let mut seg = [0u8; 20 + 1460];
    let len = match proto::build_tcp(
        OUR_IP, t.dst_ip, t.src_port, t.dst_port, t.snd_nxt, t.rcv_nxt, flags, TCP_WINDOW, payload,
        &mut seg,
    ) {
        Some(l) => l,
        None => return false,
    };
    send_ipv4(t.dst_mac, t.dst_ip, proto::IP_PROTO_TCP, &seg[..len])
}

/// Poll for the next TCP segment of this connection. Copies its payload into
/// `out` and returns `(seq, ack, flags, payload_len)`, or None on timeout.
fn tcp_poll(
    t: &Tcp,
    out: &mut [u8],
    budget: &mut proto::RecvBudget,
) -> Option<(u32, u32, u8, usize)> {
    for _ in 0..MAX_FRAMES_PER_POLL {
        // The absolute per-operation deadline is checked here, at the single
        // point every receive path funnels through, so no amount of dribbled or
        // flooded traffic can keep the core spinning past it.
        if budget.over_budget(cntpct()) {
            return None;
        }
        let rx: &mut [u8] = unsafe { &mut (*nb()).rx_scratch };
        let n = recv_frame(rx)?;
        // Charge every received frame, including ones later rejected by the
        // filters below, so unrelated traffic cannot defeat the byte cap.
        budget.charge(n);
        if n < 34 || u16::from_be_bytes([rx[12], rx[13]]) != ET_IPV4 {
            continue;
        }
        if rx[23] != proto::IP_PROTO_TCP || rx[26..30] != t.dst_ip {
            continue;
        }
        let ihl = ((rx[14] & 0x0f) as usize) * 4;
        let ip_total = u16::from_be_bytes([rx[16], rx[17]]) as usize;
        let seg_off = 14 + ihl;
        let seg_end = 14 + ip_total;
        if ihl < 20 || seg_end > n || seg_off + 20 > seg_end {
            continue;
        }
        if rx[30..34] != OUR_IP || proto::ipv4_checksum(&rx[14..seg_off]) != 0 {
            continue;
        }
        let src_ip = [rx[26], rx[27], rx[28], rx[29]];
        let dst_ip = [rx[30], rx[31], rx[32], rx[33]];
        if proto::transport_checksum(src_ip, dst_ip, proto::IP_PROTO_TCP, &rx[seg_off..seg_end])
            != 0
        {
            continue;
        }
        let seg = match proto::parse_tcp(&rx[seg_off..seg_end]) {
            Some(s) => s,
            None => continue,
        };
        if seg.src_port != t.dst_port || seg.dst_port != t.src_port {
            continue;
        }
        // An RST is only credible when its sequence number is exactly next.
        if seg.flags & proto::TCP_RST != 0 && seg.seq != t.rcv_nxt {
            continue;
        }
        let dlen = core::cmp::min(seg.data_len, out.len());
        let dstart = seg_off + seg.data_off;
        out[..dlen].copy_from_slice(&rx[dstart..dstart + dlen]);
        return Some((seg.seq, seg.ack, seg.flags, dlen));
    }
    None
}

/// Open a TCP connection with the three-way handshake. Retransmits the SYN a
/// bounded number of times so a lost packet cannot hang the client.
fn tcp_connect(
    dst_ip: [u8; 4],
    dst_mac: [u8; 6],
    dst_port: u16,
    budget: &mut proto::RecvBudget,
) -> Option<Tcp> {
    let iss = rand32();
    let src_port = 0xC000 | (rand16() & 0x0fff);
    let mut t = Tcp {
        dst_ip,
        dst_mac,
        dst_port,
        src_port,
        snd_nxt: iss,
        rcv_nxt: 0,
    };
    let mut scratch = [0u8; 64];
    for _ in 0..6 {
        // SYN carries one sequence number.
        t.snd_nxt = iss;
        tcp_send(&t, proto::TCP_SYN, &[]);
        if let Some((seq, ack, flags, _)) = tcp_poll(&t, &mut scratch, budget) {
            if flags & proto::TCP_RST != 0 {
                return None;
            }
            if flags & (proto::TCP_SYN | proto::TCP_ACK) == (proto::TCP_SYN | proto::TCP_ACK)
                && ack == iss.wrapping_add(1)
            {
                t.rcv_nxt = seq.wrapping_add(1);
                t.snd_nxt = iss.wrapping_add(1);
                tcp_send(&t, proto::TCP_ACK, &[]);
                return Some(t);
            }
        }
    }
    None
}

/// Send the FIN teardown and briefly acknowledge the peer's FIN.
fn tcp_close(t: &mut Tcp, budget: &mut proto::RecvBudget) {
    tcp_send(t, proto::TCP_FIN | proto::TCP_ACK, &[]);
    t.snd_nxt = t.snd_nxt.wrapping_add(1);
    let mut scratch = [0u8; 64];
    for _ in 0..4 {
        match tcp_poll(t, &mut scratch, budget) {
            Some((seq, _ack, flags, dlen)) => {
                if flags & proto::TCP_FIN != 0 {
                    t.rcv_nxt = seq.wrapping_add(dlen as u32).wrapping_add(1);
                    tcp_send(t, proto::TCP_ACK, &[]);
                    break;
                }
            }
            None => break,
        }
    }
}

// --- HTTP/1.1 client ---------------------------------------------------------

/// Perform an HTTP/1.1 GET (wrapper over `http_request`).
fn http_get(
    dst_ip: [u8; 4],
    dst_mac: [u8; 6],
    port: u16,
    host: &str,
    path: &str,
    header: Option<&[u8]>,
) -> Option<(u16, usize, usize)> {
    http_request(dst_ip, dst_mac, port, host, path, header, "GET", None)
}

/// Perform an HTTP/1.1 request with a fixed method and optional bounded body.
/// The full response (status line, headers, body) is assembled into the netbuf
/// `body` region. Returns `(status, body_offset, total_len)`.
#[allow(clippy::too_many_arguments)]
fn http_request(
    dst_ip: [u8; 4],
    dst_mac: [u8; 6],
    port: u16,
    host: &str,
    path: &str,
    header: Option<&[u8]>,
    method: &str,
    body: Option<&[u8]>,
) -> Option<(u16, usize, usize)> {
    // One absolute budget covers the whole operation: connect, receive, close.
    let mut budget = new_recv_budget();
    let mut t = tcp_connect(dst_ip, dst_mac, port, &mut budget)?;

    // Build the request. HTTP/1.1 with an explicit close: the server writes the
    // whole body then FINs, which is our clean end-of-body signal.
    let mut req = [0u8; 1024];
    let mut w = http::ReqWriter::new(&mut req);
    w.put(method.as_bytes());
    w.put(b" ");
    w.put(path.as_bytes());
    w.put(b" HTTP/1.1\r\nHost: ");
    w.put(host.as_bytes());
    w.put(b"\r\nUser-Agent: aurora/1.0\r\nConnection: close\r\n");
    if let Some(h) = header {
        w.put(h);
        if !h.ends_with(b"\r\n") {
            w.put(b"\r\n");
        }
    }
    if let Some(b) = body {
        w.put(b"Content-Type: text/plain; charset=utf-8\r\nContent-Length: ");
        put_decimal(&mut w, b.len());
        w.put(b"\r\n");
    }
    w.put(b"\r\n");
    if let Some(b) = body {
        w.put(b);
    }
    if w.overflowed() {
        return None;
    }
    let reqlen = w.len();
    tcp_send(&t, proto::TCP_PSH | proto::TCP_ACK, &req[..reqlen]);
    t.snd_nxt = t.snd_nxt.wrapping_add(reqlen as u32);
    zeroize::bytes(&mut req);

    let mut total = 0usize;
    let mut idle = 0;
    let mut got_fin = false;
    let mut seg = [0u8; 1600];
    loop {
        // Absolute deadline / byte cap: bytes arriving never reset it, so a slow
        // dribble or a flood of out-of-order segments (parse_tcp does no sequence
        // validation, so the loop would otherwise spin on them) is bounded.
        if budget.over_budget(cntpct()) {
            println!("[net] receive deadline exceeded (connection too slow)");
            break;
        }
        match tcp_poll(&t, &mut seg, &mut budget) {
            Some((seq, _ack, flags, dlen)) => {
                idle = 0;
                if flags & proto::TCP_RST != 0 {
                    break;
                }
                if dlen > 0 {
                    // Only in-order data advances the body; an out-of-order
                    // segment is acknowledged (to prompt retransmit) but dropped,
                    // and the deadline above bounds any resulting spin.
                    if seq == t.rcv_nxt {
                        // In-order data: append to the body region, bounded.
                        let room = BODY_MAX.saturating_sub(total);
                        let take = core::cmp::min(dlen, room);
                        unsafe {
                            let dst = (*nb()).body.as_mut_ptr().add(total);
                            core::ptr::copy_nonoverlapping(seg.as_ptr(), dst, take);
                        }
                        total += take;
                        t.rcv_nxt = t.rcv_nxt.wrapping_add(dlen as u32);
                    }
                    // Acknowledge (cumulative) either way.
                    tcp_send(&t, proto::TCP_ACK, &[]);
                }
                if flags & proto::TCP_FIN != 0 {
                    // The FIN consumes one sequence number if it is in order.
                    if seq.wrapping_add(dlen as u32) == t.rcv_nxt {
                        t.rcv_nxt = t.rcv_nxt.wrapping_add(1);
                    }
                    tcp_send(&t, proto::TCP_ACK, &[]);
                    got_fin = true;
                    break;
                }
                if total >= BODY_MAX {
                    break;
                }
            }
            None => {
                idle += 1;
                if idle >= 6 {
                    break;
                }
            }
        }
    }

    // Send our FIN. If the peer already FINed we still send ours for a clean
    // close; otherwise this initiates the teardown.
    let _ = got_fin;
    tcp_close(&mut t, &mut budget);

    http::finish_http_response(total, false)
}

// --- TLS 1.3 client ----------------------------------------------------------
//
// A from-scratch TLS 1.3 client (RFC 8446), one connection at a time, offering
// TLS_CHACHA20_POLY1305_SHA256, TLS_AES_128_GCM_SHA256 and
// TLS_AES_128_CCM_SHA256 with x25519 key
// exchange. P-384 ECDHE was withdrawn after review; P-384 remains only for
// certificate-signature verification. The pure protocol
// logic (key schedule, record framing, message parse/build) lives in `tls.rs`
// and is host-tested against the RFC 8448 trace; this drives it over the TCP
// client above. All session secrets live in the wiped `netbuf` region.

#[inline]
fn nb_tls() -> *mut TlsScratch {
    unsafe { addr_of_mut!((*nb()).tls) }
}

/// Pull one TCP segment and append in-order payload to the TLS stream buffer.
/// Returns `(made_progress, saw_fin)`.
fn tls_tcp_fill(
    t: &mut Tcp,
    stream_len: &mut usize,
    budget: &mut proto::RecvBudget,
) -> (bool, bool) {
    let mut seg = [0u8; 1600];
    match tcp_poll(t, &mut seg, budget) {
        Some((seq, _ack, flags, dlen)) => {
            if flags & proto::TCP_RST != 0 {
                return (false, true);
            }
            let mut progress = false;
            if dlen > 0 {
                let ts = unsafe { &mut *nb_tls() };
                let room = TLS_STREAM_MAX.saturating_sub(*stream_len);
                if seq == t.rcv_nxt && dlen <= room {
                    ts.stream[*stream_len..*stream_len + dlen].copy_from_slice(&seg[..dlen]);
                    *stream_len += dlen;
                    t.rcv_nxt = t.rcv_nxt.wrapping_add(dlen as u32);
                    progress = true;
                }
                // Acknowledge our current cumulative sequence either way; a drop
                // (out of order or no room) is recovered by the peer retransmit.
                tcp_send(t, proto::TCP_ACK, &[]);
            }
            let mut fin = false;
            if flags & proto::TCP_FIN != 0 {
                if seq.wrapping_add(dlen as u32) == t.rcv_nxt {
                    t.rcv_nxt = t.rcv_nxt.wrapping_add(1);
                }
                tcp_send(t, proto::TCP_ACK, &[]);
                fin = true;
                progress = true;
            }
            (progress, fin)
        }
        None => (false, false),
    }
}

/// Read exactly one TLS record into `nb().tls.rec`, consuming it from the stream
/// buffer. Returns the record length, or None on close/timeout/oversize.
fn tls_read_record(
    t: &mut Tcp,
    stream_len: &mut usize,
    budget: &mut proto::RecvBudget,
) -> Option<usize> {
    let mut idle = 0;
    let mut fin = false;
    loop {
        // Absolute per-operation deadline / byte cap. This is what defeats the
        // slowloris: `tls_tcp_fill` reports progress on every in-order byte, so
        // the idle counter below never trips while a peer dribbles a record body
        // that never completes. The deadline does not reset when a byte arrives.
        if budget.over_budget(cntpct()) {
            if budget.bytes_exceeded() {
                println!("[net] receive byte cap exceeded (connection flooding)");
            } else {
                println!("[net] receive deadline exceeded (connection too slow)");
            }
            return None;
        }
        if *stream_len >= 5 {
            let ts = unsafe { &mut *nb_tls() };
            let len = ((ts.stream[3] as usize) << 8) | ts.stream[4] as usize;
            let total = 5 + len;
            if total > TLS_REC_MAX {
                return None;
            }
            if total <= *stream_len {
                ts.rec[..total].copy_from_slice(&ts.stream[..total]);
                ts.stream.copy_within(total..*stream_len, 0);
                *stream_len -= total;
                return Some(total);
            }
        }
        if fin {
            return None;
        }
        let (prog, f) = tls_tcp_fill(t, stream_len, budget);
        if f {
            fin = true;
        }
        if prog {
            idle = 0;
        } else {
            idle += 1;
            if idle >= 12 {
                return None;
            }
        }
    }
}

/// Send a byte buffer over TCP as one or more PSH|ACK segments.
fn tls_tcp_send(t: &mut Tcp, data: &[u8]) {
    let mut off = 0;
    while off < data.len() {
        let n = core::cmp::min(1400, data.len() - off);
        tcp_send(t, proto::TCP_PSH | proto::TCP_ACK, &data[off..off + n]);
        t.snd_nxt = t.snd_nxt.wrapping_add(n as u32);
        off += n;
    }
}

#[derive(Clone, Copy, Default)]
struct TlsPolicy {
    insecure: bool,
    require_ocsp: bool,
}

/// Drain and process every complete handshake message currently buffered in
/// `nb().tls.hs_buf`, updating the transcript and TLS state. Returns Some(true)
/// once the server Finished has been verified, Some(false) if it needs more
/// bytes, or None on a fatal handshake error.
fn tls_process_handshake(
    hs_len: &mut usize,
    host: &str,
    now: Option<x509::DateTime>,
    policy: TlsPolicy,
) -> Option<bool> {
    let insecure = policy.insecure;
    let require_ocsp = policy.require_ocsp;
    loop {
        let (mtype, msg_total) = {
            let ts = unsafe { &*nb_tls() };
            if *hs_len < 4 {
                return Some(false);
            }
            let blen = ((ts.hs_buf[1] as usize) << 16)
                | ((ts.hs_buf[2] as usize) << 8)
                | ts.hs_buf[3] as usize;
            let total = 4 + blen;
            if total > TLS_HS_MAX {
                return None;
            }
            if *hs_len < total {
                return Some(false);
            }
            (ts.hs_buf[0], total)
        };

        let mut finished = false;
        {
            let ts = unsafe { &mut *nb_tls() };
            if !ts.session.hs_order.on_message(mtype) {
                println!("[tls] unexpected server handshake message {}", mtype);
                return None;
            }
        }
        match mtype {
            tls::HS_ENCRYPTED_EXTENSIONS => {
                // Parse the extension list rather than accepting ignored bytes:
                // only the offered supported_groups extension is legal here for
                // this client. Unknown or duplicate extensions abort.
                let ts = unsafe { &*nb_tls() };
                if !tls::validate_encrypted_extensions(&ts.hs_buf[..msg_total]) {
                    println!("[tls] refusing invalid EncryptedExtensions");
                    return None;
                }
                let ts = unsafe { &mut *nb_tls() };
                ts.session.transcript.update(&ts.hs_buf[..msg_total]);
            }
            tls::HS_CERTIFICATE => {
                {
                    let ts = unsafe { &mut *nb_tls() };
                    ts.session.transcript.update(&ts.hs_buf[..msg_total]);
                }
                // Verify the presented chain to an embedded root and extract the
                // leaf's facts. Parse under a shared borrow, copying everything we
                // need to the stack before taking a mutable borrow to store it.
                let mut chain_ok = false;
                let mut name_ok = false;
                let mut leaf_alg = 3u8;
                let mut leaf_pub = [0u8; 32];
                let mut leaf_ec = [0u8; 65];
                let mut leaf_ec384 = [0u8; 97];
                let mut leaf_rsa = [0u8; TLS_RSA_KEY_MAX];
                let mut leaf_rsa_len = 0usize;
                let mut subj = [0u8; TLS_SUBJECT_MAX];
                let mut subj_len = 0usize;
                let mut reject: Option<&'static str> = None;
                {
                    let ts = unsafe { &*nb_tls() };
                    let msg = &ts.hs_buf[..msg_total];
                    if let Some(now) = now {
                        match certchain::verify_message(msg, now) {
                            Ok(_) => chain_ok = true,
                            Err(e) => {
                                if !insecure {
                                    reject = Some(e.as_str());
                                }
                            }
                        }
                        if chain_ok && require_ocsp {
                            match crate::ocsp::verify_stapled_certificate_message(msg, now) {
                                Ok(()) => println!("[tls] OCSP staple verified: good (issuer-signed)"),
                                Err(e) => {
                                    if !insecure {
                                        reject = Some(e.as_str());
                                    }
                                }
                            }
                        }
                    } else if !insecure {
                        reject = Some("system clock unavailable: PL031 RTC missing or invalid");
                    }
                    // The leaf is the first presented certificate; parse it for the
                    // name check, subject display, and the CertificateVerify key.
                    let mut ders: [&[u8]; certchain::MAX_CHAIN] = [&[]; certchain::MAX_CHAIN];
                    let leaf_der = match certchain::split_certs(msg, &mut ders) {
                        Some((c, _)) if c > 0 => Some(ders[0]),
                        _ => None,
                    };
                    if let Some(der) = leaf_der {
                        if let Some(cert) = x509::parse_certificate(der) {
                            if let Some(cn) = cert.subject_cn() {
                                let n = core::cmp::min(cn.len(), TLS_SUBJECT_MAX);
                                subj[..n].copy_from_slice(&cn[..n]);
                                subj_len = n;
                            }
                            name_ok = match parse_ipv4(host) {
                                Some(ip) => cert.matches_ip(&ip),
                                None => cert.matches_dns(host),
                            };
                            leaf_alg = match cert.spki_alg {
                                x509::SpkiAlg::Ed25519 => {
                                    if cert.spki_key.len() == 32 {
                                        leaf_pub.copy_from_slice(cert.spki_key);
                                    }
                                    0
                                }
                                x509::SpkiAlg::EcP256 => {
                                    if let Some(pt) = cert.ec_p256_point() {
                                        leaf_ec.copy_from_slice(pt);
                                    }
                                    1
                                }
                                x509::SpkiAlg::EcP384 => {
                                    if let Some(pt) = cert.ec_p384_point() {
                                        leaf_ec384.copy_from_slice(pt);
                                    }
                                    4
                                }
                                x509::SpkiAlg::Rsa => {
                                    if cert.spki_key.len() <= TLS_RSA_KEY_MAX {
                                        leaf_rsa_len = cert.spki_key.len();
                                        leaf_rsa[..leaf_rsa_len].copy_from_slice(cert.spki_key);
                                    }
                                    2
                                }
                                _ => 3,
                            };
                        }
                    }
                }
                // A trusted chain that does not match the requested host is still a
                // rejection in secure mode.
                if reject.is_none() && !insecure && !name_ok {
                    reject = Some("host name does not match certificate");
                }
                if let Some(why) = reject {
                    println!("[tls] certificate rejected: {}", why);
                    return None;
                }
                {
                    let ts = unsafe { &mut *nb_tls() };
                    ts.session.chain_ok = chain_ok;
                    ts.session.name_ok = name_ok;
                    ts.session.leaf_alg = leaf_alg;
                    ts.session.leaf_pub = leaf_pub;
                    ts.session.leaf_ec = leaf_ec;
                    ts.session.leaf_ec384 = leaf_ec384;
                    ts.session.leaf_rsa = leaf_rsa;
                    ts.session.leaf_rsa_len = leaf_rsa_len;
                    ts.session.subject[..subj_len].copy_from_slice(&subj[..subj_len]);
                    ts.session.subject_len = subj_len;
                    ts.session.th_cert = ts.session.transcript.hash();
                }
            }
            tls::HS_CERTIFICATE_VERIFY => {
                // Copy the pieces we need to the stack, then verify, then extend
                // the transcript. This keeps the borrows on `nb().tls` disjoint.
                // The signature buffer holds an Ed25519 (64), ECDSA DER (~72), or
                // RSA (up to 512) CertificateVerify signature.
                let mut scheme = 0u16;
                let mut sig = [0u8; 512];
                let mut sig_len = 0usize;
                let mut leaf_rsa = [0u8; TLS_RSA_KEY_MAX];
                let leaf_rsa_len = unsafe { (*nb_tls()).session.leaf_rsa_len };
                let (th, leaf_pub, leaf_ec, leaf_ec384, alg, name_ok, chain_ok) = {
                    let ts = unsafe { &*nb_tls() };
                    if let Some((sc, s)) = tls::parse_certificate_verify(&ts.hs_buf[..msg_total]) {
                        scheme = sc;
                        sig_len = s.len(); // parse_certificate_verify rejects >512
                        sig[..sig_len].copy_from_slice(&s[..sig_len]);
                    }
                    leaf_rsa[..leaf_rsa_len].copy_from_slice(&ts.session.leaf_rsa[..leaf_rsa_len]);
                    (
                        ts.session.th_cert,
                        ts.session.leaf_pub,
                        ts.session.leaf_ec,
                        ts.session.leaf_ec384,
                        ts.session.leaf_alg,
                        ts.session.name_ok,
                        ts.session.chain_ok,
                    )
                };
                let mut content = [0u8; 130];
                let clen = tls::certificate_verify_content(&th, &mut content);
                // Verify the CertificateVerify signature against the leaf key, for
                // the schemes Aurora supports and that match the leaf key type.
                let (supported, verified) = match scheme {
                    tls::SIG_ED25519 if alg == 0 => {
                        let ok = if sig_len == 64 {
                            let mut s = [0u8; 64];
                            s.copy_from_slice(&sig[..64]);
                            ed25519::verify(&leaf_pub, &content[..clen], &s)
                        } else {
                            false
                        };
                        (true, ok)
                    }
                    tls::SIG_ECDSA_P256_SHA256 if alg == 1 => {
                        let digest = crate::sha2::sha256(&content[..clen]);
                        (
                            true,
                            ecdsa_p256::verify_der(&leaf_ec, &digest, &sig[..sig_len]),
                        )
                    }
                    tls::SIG_ECDSA_P384_SHA384 if alg == 4 => {
                        let digest = crate::sha2::sha384(&content[..clen]);
                        (
                            true,
                            ecdsa_p384::verify_der(&leaf_ec384, &digest, &sig[..sig_len]),
                        )
                    }
                    tls::SIG_RSA_PSS_RSAE_SHA256 if alg == 2 => (
                        true,
                        rsa::verify_pss_sha256(
                            &leaf_rsa[..leaf_rsa_len],
                            &content[..clen],
                            &sig[..sig_len],
                        ),
                    ),
                    _ => (false, false),
                };
                let level = if insecure {
                    CertLevel::InsecurePinned
                } else if supported {
                    // Secure mode: the chain and name were already enforced at the
                    // Certificate message. The leaf binding must now verify too.
                    if verified && chain_ok && name_ok {
                        CertLevel::Authenticated
                    } else {
                        println!(
                            "[tls] CertificateVerify signature did not verify against the leaf key"
                        );
                        return None;
                    }
                } else {
                    // A scheme Aurora cannot verify against this leaf (e.g. RSA):
                    // the leaf binding is not proven, so a secure fetch must reject.
                    println!("[tls] unsupported CertificateVerify signature scheme (leaf not authenticated)");
                    return None;
                };
                let ts = unsafe { &mut *nb_tls() };
                ts.session.sig_scheme = scheme;
                ts.session.leaf_verified = verified;
                ts.session.level = level;
                ts.session.transcript.update(&ts.hs_buf[..msg_total]);
            }
            tls::HS_FINISHED => {
                let mut vd = [0u8; 32];
                let mut vd_len = 0usize;
                let (th_before, s_secret) = {
                    let ts = unsafe { &*nb_tls() };
                    if let Some(v) = tls::parse_finished(&ts.hs_buf[..msg_total]) {
                        vd_len = core::cmp::min(v.len(), 32);
                        vd[..vd_len].copy_from_slice(&v[..vd_len]);
                    }
                    (
                        ts.session.transcript.hash(),
                        crate::zeroize::Zeroizing::new(ts.session.s_hs_secret),
                    )
                };
                let expect = tls::finished_verify_data(&s_secret, &th_before);
                let mut diff = 0u8;
                for i in 0..32 {
                    diff |= expect[i] ^ vd[i];
                }
                if vd_len != 32 || diff != 0 {
                    return None;
                }
                let ts = unsafe { &mut *nb_tls() };
                if !insecure && ts.session.level != CertLevel::Authenticated {
                    println!("[tls] server Finished without authenticated certificate");
                    return None;
                }
                ts.session.transcript.update(&ts.hs_buf[..msg_total]);
                finished = true;
            }
            _ => {
                let ts = unsafe { &mut *nb_tls() };
                ts.session.transcript.update(&ts.hs_buf[..msg_total]);
            }
        }

        // Remove the processed message from the front of the buffer.
        {
            let ts = unsafe { &mut *nb_tls() };
            ts.hs_buf.copy_within(msg_total..*hs_len, 0);
        }
        *hs_len -= msg_total;
        if finished {
            if *hs_len != 0 {
                println!("[tls] bytes remain after server Finished");
                return None;
            }
            return Some(true);
        }
    }
}

/// Perform the full TLS 1.3 handshake and one HTTP/1.1 GET over the encrypted
/// channel. The decrypted response lands in the wiped `body` region; returns
/// `(status, body_offset, total_len)`. `insecure` relaxes certificate policy for
/// the deterministic local self-test (still runs the full handshake and record
/// layer). Negotiated facts are recorded in the session for `tlsinfo`.
fn https_get(
    dst_ip: [u8; 4],
    dst_mac: [u8; 6],
    port: u16,
    host: &str,
    path: &str,
    policy: TlsPolicy,
    header: Option<&[u8]>,
) -> Option<(u16, usize, usize)> {
    https_request(dst_ip, dst_mac, port, host, path, policy, header, "GET", None)
}

#[allow(clippy::too_many_arguments)]
fn https_request(
    dst_ip: [u8; 4],
    dst_mac: [u8; 6],
    port: u16,
    host: &str,
    path: &str,
    policy: TlsPolicy,
    header: Option<&[u8]>,
    method: &str,
    body: Option<&[u8]>,
) -> Option<(u16, usize, usize)> {
    let insecure = policy.insecure;
    // Fresh ephemeral key material, all resident in the wiped netbuf session.
    let fallback_before = entropy::fallback_count();
    let priv_key = crate::zeroize::Zeroizing::new(entropy::session_key());
    let client_random = entropy::session_key();
    let session_id = entropy::session_key();
    let client_pub = x25519::x25519_base(&priv_key);
    if !entropy::last_key_was_hardware() || entropy::fallback_count() != fallback_before {
        println!("[tls] refusing handshake: hardware RNG unavailable for at least one ephemeral key (timer-jitter fallback is not used for TLS)");
        return None;
    }
    {
        let s = unsafe { &mut (*nb()).tls.session };
        s.priv_key = *priv_key;
        s.client_random = client_random;
        s.session_id = session_id;
        s.ks = tls::KeySchedule::new();
        s.transcript = tls::Transcript::new();
        s.hs_order = tls::ServerHandshakeOrder::new();
        s.level = CertLevel::EncryptedUnverified;
        s.leaf_verified = false;
        s.name_ok = false;
        s.chain_ok = false;
        s.sig_scheme = 0;
        s.subject_len = 0;
        s.cipher_suite = 0;
        s.group = 0;
        s.leaf_alg = 3;
    }

    // One absolute deadline/byte-cap covers the whole TLS operation: the
    // handshake flight, the application-data read, and the close. It bounds every
    // record read regardless of how the peer paces or floods bytes. This is
    // separate from, and layered under, the round-7 HandshakeBudget below.
    let mut deadline = new_recv_budget();
    // One wall-clock sample for the whole handshake. Every certificate in the
    // chain is compared with this same instant.
    let cert_now = rtc::now_unix().and_then(x509::DateTime::from_unix);
    let mut t = tcp_connect(dst_ip, dst_mac, port, &mut deadline)?;
    let mut stream_len = 0usize;

    // ClientHello, as a plaintext handshake record.
    let mut ch = [0u8; 1024];
    let chlen = tls::build_client_hello(
        &client_random,
        &session_id,
        &client_pub,
        host,
        &mut ch,
    )?;
    unsafe { (*nb()).tls.session.transcript.update(&ch[..chlen]) };
    let mut chrec = [0u8; 5 + 1024];
    chrec[0] = tls::CT_HANDSHAKE;
    chrec[1] = 0x03;
    chrec[2] = 0x03;
    chrec[3..5].copy_from_slice(&(chlen as u16).to_be_bytes());
    chrec[5..5 + chlen].copy_from_slice(&ch[..chlen]);
    tls_tcp_send(&mut t, &chrec[..5 + chlen]);

    // A single work budget for the whole exchange: a peer cannot make us process
    // an unbounded number of records (for example a ChangeCipherSpec flood that
    // the loops skip) regardless of what it sends. Every record read below is
    // charged, so no record type can be used to spin the core.
    let mut budget = tls::HandshakeBudget::new();

    // ServerHello (plaintext handshake record; skip any ChangeCipherSpec).
    let server_pub;
    let suite;
    let group;
    loop {
        let total = tls_read_record(&mut t, &mut stream_len, &mut deadline)?;
        if !budget.charge(total) {
            println!("[tls] handshake exceeded record/byte budget");
            return None;
        }
        let ts = unsafe { &mut *nb_tls() };
        if ts.rec[0] == tls::CT_CHANGE_CIPHER_SPEC {
            continue;
        }
        if ts.rec[0] != tls::CT_HANDSHAKE {
            return None;
        }
        let len = ((ts.rec[3] as usize) << 8) | ts.rec[4] as usize;
        ts.session.transcript.update(&ts.rec[5..5 + len]);
        let sh = tls::parse_server_hello(&ts.rec[5..5 + len], &session_id)?;
        ts.session.cipher_suite = sh.cipher_suite;
        ts.session.group = sh.group;
        ts.session.server_pub = sh.server_pub;
        server_pub = sh.server_pub;
        suite = sh.cipher_suite;
        group = sh.group;
        break;
    }

    // Handshake secrets from the ECDHE shared value and the CH..SH transcript.
    let mut ecdhe = crate::zeroize::Zeroizing::new([0u8; 48]);
    let ecdhe_len = match group {
        tls::GROUP_X25519 => {
            let shared = x25519::x25519(&priv_key, &server_pub);
            if shared.iter().all(|&b| b == 0) {
                return None;
            }
            ecdhe[..32].copy_from_slice(&shared);
            32
        }
        _ => return None,
    };
    {
        let s = unsafe { &mut (*nb()).tls.session };
        s.ks.derive_handshake(&ecdhe[..ecdhe_len]);
        let th = s.transcript.hash();
        s.c_hs_secret = s.ks.client_hs_traffic(&th);
        s.s_hs_secret = s.ks.server_hs_traffic(&th);
        s.c_hs = TrafficKeys::from_secret(&s.c_hs_secret, suite);
        s.s_hs = TrafficKeys::from_secret(&s.s_hs_secret, suite);
    }

    // Read and process the encrypted handshake flight (EncryptedExtensions,
    // Certificate, CertificateVerify, Finished), possibly spanning records.
    let mut hs_len = 0usize;
    let mut done = false;
    while !done {
        let total = tls_read_record(&mut t, &mut stream_len, &mut deadline)?;
        if !budget.charge(total) {
            println!("[tls] handshake exceeded record/byte budget");
            return None;
        }
        {
            let ts = unsafe { &mut *nb_tls() };
            match ts.rec[0] {
                tls::CT_CHANGE_CIPHER_SPEC => continue,
                tls::CT_APPLICATION_DATA => {
                    let (ct, plen) = tls::open_record(&mut ts.session.s_hs, &mut ts.rec[..total])?;
                    if ct == tls::CT_ALERT {
                        return None;
                    }
                    if ct != tls::CT_HANDSHAKE {
                        continue;
                    }
                    if hs_len + plen > TLS_HS_MAX {
                        return None;
                    }
                    let (a, b) = (hs_len, hs_len + plen);
                    let src = &ts.rec[5..5 + plen];
                    ts.hs_buf[a..b].copy_from_slice(src);
                    hs_len = b;
                }
                _ => return None,
            }
        }
        done = tls_process_handshake(&mut hs_len, host, cert_now, policy)?;
    }
    if !insecure {
        let ts = unsafe { &*nb_tls() };
        if ts.session.level != CertLevel::Authenticated
            || !ts.session.leaf_verified
            || !ts.session.chain_ok
            || !ts.session.name_ok
        {
            println!("[tls] refusing to send application data without an authenticated peer");
            return None;
        }
    }

    // Application traffic keys from the CH..server-Finished transcript.
    let th_sfin;
    {
        let s = unsafe { &mut (*nb()).tls.session };
        s.ks.derive_master();
        th_sfin = s.transcript.hash();
        let cap = crate::zeroize::Zeroizing::new(s.ks.client_ap_traffic(&th_sfin));
        let sap = crate::zeroize::Zeroizing::new(s.ks.server_ap_traffic(&th_sfin));
        s.c_ap = TrafficKeys::from_secret(&cap, suite);
        s.s_ap = TrafficKeys::from_secret(&sap, suite);
    }

    // Build the whole client flight into one buffer and send it as a single TCP
    // write: a plaintext ChangeCipherSpec (middlebox compat), the encrypted
    // client Finished under the client handshake keys, and the encrypted HTTP/1.1
    // GET under the client application keys. Sending one segment instead of three
    // shrinks the surface for a dropped segment on the polled, no-data-retransmit
    // TCP client.
    let mut flight = [0u8; 6 + (5 + 4 + 32 + 1 + 16) + (5 + 1024 + 1 + 16)];
    let mut flen = 0;
    flight[..6].copy_from_slice(&[tls::CT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01]);
    flen += 6;
    {
        let c_secret = crate::zeroize::Zeroizing::new(unsafe { (*nb()).tls.session.c_hs_secret });
        let vd = tls::finished_verify_data(&c_secret, &th_sfin);
        let mut fin_msg = [0u8; 4 + 32];
        fin_msg[0] = tls::HS_FINISHED;
        fin_msg[3] = 32;
        fin_msg[4..].copy_from_slice(&vd);
        let k = unsafe { &mut (*nb()).tls.session.c_hs };
        flen += tls::seal_record(k, tls::CT_HANDSHAKE, &fin_msg, &mut flight[flen..])?;
    }
    let mut req = [0u8; 1024];
    let mut w = http::ReqWriter::new(&mut req);
    w.put(method.as_bytes());
    w.put(b" ");
    w.put(path.as_bytes());
    w.put(b" HTTP/1.1\r\nHost: ");
    w.put(host.as_bytes());
    w.put(b"\r\nUser-Agent: aurora-tls/1.0\r\nConnection: close\r\n");
    if let Some(h) = header {
        w.put(h);
        if !h.ends_with(b"\r\n") {
            w.put(b"\r\n");
        }
    }
    if let Some(b) = body {
        w.put(b"Content-Type: text/plain; charset=utf-8\r\nContent-Length: ");
        put_decimal(&mut w, b.len());
        w.put(b"\r\n");
    }
    w.put(b"\r\n");
    if let Some(b) = body {
        w.put(b);
    }
    if w.overflowed() {
        return None;
    }
    let reqlen = w.len();
    {
        let k = unsafe { &mut (*nb()).tls.session.c_ap };
        flen += tls::seal_record(
            k,
            tls::CT_APPLICATION_DATA,
            &req[..reqlen],
            &mut flight[flen..],
        )?;
    }
    tls_tcp_send(&mut t, &flight[..flen]);
    zeroize::bytes(&mut req);

    // Read encrypted application records; decrypt into the wiped body region.
    // Post-handshake handshake messages (NewSessionTicket) are ignored.
    let mut total_body = 0usize;
    let mut saw_close_notify = false;
    while let Some(rlen) = tls_read_record(&mut t, &mut stream_len, &mut deadline) {
        if !budget.charge(rlen) {
            println!("[tls] exceeded post-handshake record/byte budget");
            break;
        }
        let ts = unsafe { &mut *nb_tls() };
        match ts.rec[0] {
            tls::CT_CHANGE_CIPHER_SPEC => continue,
            tls::CT_APPLICATION_DATA => {
                let (ct, plen) = match tls::open_record(&mut ts.session.s_ap, &mut ts.rec[..rlen]) {
                    Some(x) => x,
                    None => break,
                };
                match ct {
                    tls::CT_APPLICATION_DATA => {
                        let room = BODY_MAX.saturating_sub(total_body);
                        let take = core::cmp::min(plen, room);
                        unsafe {
                            let s = ts.rec.as_ptr().add(5);
                            let d = (*nb()).body.as_mut_ptr().add(total_body);
                            core::ptr::copy_nonoverlapping(s, d, take);
                        }
                        total_body += take;
                        if total_body >= BODY_MAX {
                            break;
                        }
                    }
                    tls::CT_ALERT => {
                        // A clean TLS close is the only acceptable substitute for
                        // HTTP framing when the response has no Content-Length.
                        if plen == 2 && ts.rec[5] == 1 && ts.rec[6] == 0 {
                            saw_close_notify = true;
                        }
                        break;
                    }
                    _ => { /* NewSessionTicket / KeyUpdate: ignore */ }
                }
            }
            _ => break,
        }
    }

    tcp_close(&mut t, &mut deadline);

    http::finish_http_response(total_body, saw_close_notify)
}

fn cert_level_str(l: CertLevel) -> &'static str {
    match l {
        CertLevel::Authenticated => "authenticated (chain verified to a trusted root, CertificateVerify bound to the leaf key, host name matched)",
        CertLevel::EncryptedUnverified => "encrypted, certificate chain not anchored to a trusted root",
        CertLevel::InsecurePinned => "insecure/pinned self-test mode (-k)",
    }
}

fn sig_scheme_str(s: u16) -> &'static str {
    match s {
        tls::SIG_ED25519 => "ed25519",
        tls::SIG_ECDSA_P256_SHA256 => "ecdsa_secp256r1_sha256",
        tls::SIG_ECDSA_P384_SHA384 => "ecdsa_secp384r1_sha384",
        tls::SIG_RSA_PSS_RSAE_SHA256 => "rsa_pss_rsae_sha256",
        tls::SIG_RSA_PKCS1_SHA256 => "rsa_pkcs1_sha256",
        0 => "none",
        _ => "other",
    }
}

/// Print the negotiated TLS parameters recorded on the last handshake.
fn print_tls_info() {
    let s = unsafe { &(*nb()).tls.session };
    let suite = match s.cipher_suite {
        tls::TLS_CHACHA20_POLY1305_SHA256 => "TLS_CHACHA20_POLY1305_SHA256",
        tls::TLS_AES_128_GCM_SHA256 => "TLS_AES_128_GCM_SHA256",
        tls::TLS_AES_128_CCM_SHA256 => "TLS_AES_128_CCM_SHA256",
        tls::TLS_AES_128_CCM_8_SHA256 => "TLS_AES_128_CCM_8_SHA256",
        _ => "unknown",
    };
    let group = match s.group {
        tls::GROUP_X25519 => "x25519",
        _ => "unknown",
    };
    println!("[tls] version: TLS 1.3");
    println!("[tls] cipher suite: {} ({:#06x})", suite, s.cipher_suite);
    println!("[tls] key exchange group: {} ({:#06x})", group, s.group);
    println!(
        "[tls] server CertificateVerify scheme: {} ({:#06x}), leaf signature verified: {}",
        sig_scheme_str(s.sig_scheme),
        s.sig_scheme,
        s.leaf_verified
    );
    if s.subject_len > 0 {
        let subj = core::str::from_utf8(&s.subject[..s.subject_len]).unwrap_or("<binary>");
        print!("[tls] certificate subject CN: ");
        print_untrusted(subj.as_bytes());
        println!();
    } else {
        println!("[tls] certificate subject CN: <none>");
    }
    println!("[tls] validation level: {}", cert_level_str(s.level));
}

// --- Shell entry points ------------------------------------------------------

/// Parse `dotted` as an IPv4 address, e.g. "10.0.2.2".
fn parse_ipv4(dotted: &str) -> Option<[u8; 4]> {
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

/// Split `scheme://host[:port]/path` for http and https. The host-testable
/// parser also enforces host syntax and request-target byte policy.
fn parse_url_scheme(url: &str) -> Option<(bool, &str, u16, &str)> {
    proto::parse_http_url(url)
}

/// Resolve a URL host to an IPv4 address: dotted-decimal is used directly, a name
/// goes through DNS on the default nameserver.
fn resolve_host(host: &str) -> Option<[u8; 4]> {
    if !proto::valid_http_host(host) {
        return None;
    }
    if let Some(ip) = parse_ipv4(host) {
        return Some(ip);
    }
    resolve(host, DEFAULT_NS, 53)
}

fn print_ip(ip: [u8; 4]) {
    print!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
}

/// Print an untrusted response body with terminal-control characters escaped.
/// Normal printable text and newlines still read as text; ESC and other control
/// bytes become `\xNN` so a server cannot inject terminal control sequences.
fn print_untrusted(body: &[u8]) {
    match core::str::from_utf8(body) {
        Ok(s) => {
            for ch in s.chars() {
                if ch.is_control() && ch != '\n' && ch != '\t' {
                    print!("\\u{{{:x}}}", ch as u32);
                } else {
                    print!("{}", ch);
                }
            }
        }
        Err(_) => {
            for b in body {
                print!("{:02x}", b);
            }
        }
    }
}

/// Count occurrences of `needle` across the whole netbuf region.
fn scan_netbuf(needle: &[u8]) -> u64 {
    let (start, end) = mem::netbuf_region_range();
    let n = needle.len();
    if n == 0 || end - start < n {
        return 0;
    }
    let first = needle[0];
    let mut count = 0u64;
    let mut p = start;
    let last = end - n;
    while p <= last {
        if unsafe { core::ptr::read_volatile(p as *const u8) } == first {
            let mut ok = true;
            for (i, &nb) in needle.iter().enumerate().skip(1) {
                if unsafe { core::ptr::read_volatile((p + i) as *const u8) } != nb {
                    ok = false;
                    break;
                }
            }
            if ok {
                count += 1;
            }
        }
        p += 1;
    }
    count
}

fn put_decimal(w: &mut http::ReqWriter<'_>, n: usize) {
    let mut digits = [0u8; 20];
    let mut v = n;
    let mut i = digits.len();
    if v == 0 {
        i -= 1;
        digits[i] = b'0';
    } else {
        while v > 0 {
            i -= 1;
            digits[i] = b'0' + (v % 10) as u8;
            v /= 10;
        }
    }
    w.put(&digits[i..]);
}

const MAX_POST_BODY: usize = 128;

/// `post <url> <body>`: one HTTP/1.1 POST with a bounded plain-text body.
fn request_method(method: &'static str, url: &str, body: Option<&str>) {
    let body_bytes = body.map(str::as_bytes);
    if let Some(b) = body_bytes {
        if b.is_empty() {
            println!("[send] empty body");
            return;
        }
        if b.len() > MAX_POST_BODY {
            println!("[send] body too large (max {} bytes)", MAX_POST_BODY);
            return;
        }
    }
    let (is_tls, host, port, path) = match parse_url_scheme(url) {
        Some(x) => x,
        None => {
            println!("[send] bad url (expected http(s)://host[:port]/path)");
            return;
        }
    };
    if !crate::session::net_allowed(host, port) {
        println!(
            "[net] denied: no network capability for {}:{} (try 'cap net host {})",
            host, port, host
        );
        return;
    }
    if !init() {
        println!("[net] device unavailable");
        return;
    }
    let scheme = if is_tls { "https" } else { "http" };
    print!(
        "[send] {} {}://{}:{}{} -> resolving {} ... ",
        method, scheme, host, port, path, host
    );
    let ip = match resolve_host(host) {
        Some(ip) => {
            print_ip(ip);
            println!();
            ip
        }
        None => {
            println!("FAILED (dns)");
            return;
        }
    };
    let mac = match next_hop_mac(ip) {
        Some(m) => m,
        None => {
            println!("[send] ARP failed for next hop");
            return;
        }
    };
    let result = if is_tls {
        https_request(
            ip,
            mac,
            port,
            host,
            path,
            TlsPolicy::default(),
            None,
            method,
            body_bytes,
        )
    } else {
        http_request(ip, mac, port, host, path, None, method, body_bytes)
    };
    match result {
        Some((status, body_off, total)) => {
            if is_tls {
                print_tls_info();
            }
            let body_len = total.saturating_sub(body_off);
            println!("[send] {} HTTP status: {}, body {} bytes", method, status, body_len);
            let show = core::cmp::min(body_len, 1024);
            let response = unsafe { &(&(*nb()).body)[body_off..body_off + show] };
            print!("[send] body: ");
            print_untrusted(response);
            println!();
        }
        None => println!("[send] {} request failed (no response / TLS or HTTP error)", method),
    }
}

/// `post <url> <body>`: one bounded POST with fixed plain-text content headers.
pub fn shell_post(args: &str) {
    let args = args.trim();
    let (url, body) = match args.split_once(char::is_whitespace) {
        Some((u, b)) => (u, b.trim_start()),
        None => {
            println!("usage: post <http(s)-url> <body>");
            return;
        }
    };
    if body.is_empty() {
        println!("[post] empty body (usage: post <url> <body>)");
        return;
    }
    request_method("POST", url, Some(body));
}

/// `send <METHOD> <url> [body]`: allowlisted GET/POST/PUT/DELETE with the same
/// bounded fixed-header request policy. Other methods and arbitrary headers are
/// deliberately not accepted.
pub fn shell_send(args: &str) {
    let args = args.trim();
    let (method_arg, rest) = match args.split_once(char::is_whitespace) {
        Some(x) => x,
        None => {
            println!("usage: send <GET|POST|PUT|DELETE> <http(s)-url> [body]");
            return;
        }
    };
    let rest = rest.trim_start();
    let (url, body) = match rest.split_once(char::is_whitespace) {
        Some((u, b)) => (u, Some(b.trim_start())),
        None => (rest, None),
    };
    let method = if method_arg.eq_ignore_ascii_case("GET") {
        "GET"
    } else if method_arg.eq_ignore_ascii_case("POST") {
        "POST"
    } else if method_arg.eq_ignore_ascii_case("PUT") {
        "PUT"
    } else if method_arg.eq_ignore_ascii_case("DELETE") {
        "DELETE"
    } else {
        println!("[send] method not allowed (GET|POST|PUT|DELETE only)");
        return;
    };
    if method == "GET" && body.is_some() {
        println!("[send] GET does not take a body");
        return;
    }
    request_method(method, url, body);
}

/// `fetch [-k] <url>`: resolve, connect, GET, and print the status and body. An
/// `https://` URL runs the from-scratch TLS 1.3 client over TCP 443; `-k` selects
/// the insecure/pinned mode for the deterministic local self-test.
pub fn shell_fetch(args: &str) {
    let mut insecure = false;
    let mut follow = false;
    let mut require_ocsp = false;
    let mut rest = args;
    loop {
        if let Some(r) = rest.strip_prefix("-k") {
            insecure = true;
            rest = r.trim_start();
            continue;
        }
        if let Some(r) = rest.strip_prefix("-L") {
            follow = true;
            rest = r.trim_start();
            continue;
        }
        if let Some(r) = rest.strip_prefix("--require-ocsp") {
            require_ocsp = true;
            rest = r.trim_start();
            continue;
        }
        break;
    }
    if require_ocsp && insecure {
        println!("[fetch] --require-ocsp cannot be combined with -k");
        return;
    }
    const MAX_REDIRECTS: u8 = 5;
    let mut redirects_left = if follow { MAX_REDIRECTS } else { 0 };
    let mut current = String::from(rest);
    let mut previous_was_tls = false;
    let mut insecure_origin: Option<(String, u16)> = None;
    loop {
        let url = current.as_str();
        let (is_tls, host, port, path) = match parse_url_scheme(url) {
            Some(x) => x,
            None => {
                println!("[fetch] bad url (expected http(s)://host[:port]/path)");
                return;
            }
        };
        if previous_was_tls && !is_tls {
            println!("[fetch] refusing https -> http redirect downgrade");
            return;
        }
        if require_ocsp && !is_tls {
            println!("[fetch] --require-ocsp requires an https:// URL");
            return;
        }
        if insecure {
            if insecure_origin.is_none() {
                insecure_origin = Some((String::from(host), port));
            } else if insecure_origin
                .as_ref()
                .is_some_and(|(h, p)| h.as_str() != host || *p != port)
            {
                insecure = false;
                println!("[fetch] -k limited to the original origin; requiring verified TLS on this redirect");
            }
        }
        previous_was_tls = is_tls;
        if !crate::session::net_allowed(host, port) {
            println!(
                "[net] denied: no network capability for {}:{} (try 'cap net' or 'cap net host {})",
                host, port, host
            );
            return;
        }
        if !init() {
            println!("[net] device unavailable");
            return;
        }
        let scheme = if is_tls { "https" } else { "http" };
        print!(
            "[fetch] GET {}://{}:{}{} -> resolving {} ... ",
            scheme, host, port, path, host
        );
        let ip = match resolve_host(host) {
            Some(ip) => {
                print_ip(ip);
                println!();
                ip
            }
            None => {
                println!("FAILED (dns)");
                return;
            }
        };
        let mac = match next_hop_mac(ip) {
            Some(m) => m,
            None => {
                println!("[fetch] ARP failed for next hop");
                return;
            }
        };
        let result = if is_tls {
            https_get(ip, mac, port, host, path, TlsPolicy { insecure, require_ocsp }, None)
        } else {
            http_get(ip, mac, port, host, path, None)
        };
        match result {
            Some((status, body_off, total)) => {
                if follow && (300..400).contains(&status) {
                    if redirects_left == 0 {
                        println!(
                            "[fetch] redirect limit reached ({} redirects); not following {}",
                            MAX_REDIRECTS, current
                        );
                    } else {
                        // Copy the Location value into an owned String before the
                        // next request can overwrite the shared netbuf body.
                        let next = {
                            let resp = unsafe { &(&(*nb()).body)[..total] };
                            proto::http_header_value(resp, body_off, b"location")
                                .and_then(|v| core::str::from_utf8(v).ok())
                                .and_then(|loc| proto::resolve_http_location(url, loc))
                        };
                        match next {
                            Some(next_url) => {
                                println!("[fetch] redirect {} -> {}", status, next_url);
                                redirects_left -= 1;
                                current = next_url;
                                continue;
                            }
                            None => println!("[fetch] redirect without a usable Location header"),
                        }
                    }
                }
                if is_tls {
                    print_tls_info();
                }
                let body_len = total.saturating_sub(body_off);
                println!("[fetch] HTTP status: {}, body {} bytes", status, body_len);
                // Print a bounded slice of the body so a large response cannot flood
                // the console. The body lives in the netbuf region, scrubbed on wipe.
                let show = core::cmp::min(body_len, 1024);
                print!("[fetch] body: ");
                let body = unsafe { &(&(*nb()).body)[body_off..body_off + show] };
                print_untrusted(body);
                println!();
                return;
            }
            None => {
                if is_tls && insecure {
                    println!("[fetch] request failed. -k relaxes the certificate check but still needs a TLS 1.3 peer offering a supported cipher suite and key exchange (the bundled local self-test server provides one)");
                } else {
                    println!("[fetch] request failed (no response / TLS or HTTP error)");
                }
                return;
            }
        }
    }
}

/// `fetch-with <vault-key> <https-url>`: the only path that turns a vault entry
/// into an outbound credential. The session must hold CAP_NET + CAP_VAULT and a
/// grant for this exact host/port. The caller receives the response; the secret
/// is never printed or returned. `-k` is deliberately not accepted.
pub fn shell_brokered_fetch(args: &str) {
    let mut it = args.split_whitespace();
    let key = match it.next() {
        Some(k) => k,
        None => {
            println!("usage: fetch-with <vault-key> <https-url>");
            return;
        }
    };
    let url = match it.next() {
        Some(u) => u,
        None => {
            println!("usage: fetch-with <vault-key> <https-url>");
            return;
        }
    };
    if it.next().is_some() {
        println!("usage: fetch-with <vault-key> <https-url>");
        return;
    }
    let (is_tls, host, port, path) = match parse_url_scheme(url) {
        Some(x) => x,
        None => {
            println!("[broker] bad https url");
            return;
        }
    };
    if !is_tls {
        println!("[broker] denied: secret-use requires HTTPS");
        return;
    }
    if !crate::session::net_allowed(host, port) {
        println!(
            "[broker] denied: no network capability for {}:{} (try 'cap net' or 'cap net host {})",
            host, port, host
        );
        return;
    }

    // Read the secret only after the exact host/port grant is checked. This
    // zeroizing stack buffer is the only plaintext copy used to build the
    // request header.
    let mut secret = [0u8; MAX_VAL];
    let (n, max_response) = match crate::session::copy_authorized_secret(key, host, port, path, &mut secret) {
        Some(x) => x,
        None => {
            println!("[broker] denied: no matching secret-use grant for this host and port");
            return;
        }
    };
    // A credential is an HTTP header token here. Reject CR/LF and controls so a
    // vault value can never inject a second header or request.
    if !secret[..n].iter().all(|&b| (0x20..0x7f).contains(&b)) {
        zeroize::bytes(&mut secret);
        println!("[broker] denied: secret is not a single-line printable token");
        return;
    }
    let mut header = [0u8; 256];
    let prefix = b"Authorization: Bearer ";
    let suffix = b"\r\n";
    let total = prefix.len() + n + suffix.len();
    if total > header.len() {
        zeroize::bytes(&mut secret);
        println!("[broker] denied: secret too large for a request header");
        return;
    }
    header[..prefix.len()].copy_from_slice(prefix);
    header[prefix.len()..prefix.len() + n].copy_from_slice(&secret[..n]);
    header[prefix.len() + n..total].copy_from_slice(suffix);
    zeroize::bytes(&mut secret);

    if !init() {
        zeroize::bytes(&mut header);
        println!("[net] device unavailable");
        return;
    }
    print!(
        "[broker] GET https://{}:{}{} with {} (value hidden) -> resolving ... ",
        host, port, path, key
    );
    let ip = match resolve_host(host) {
        Some(ip) => ip,
        None => {
            zeroize::bytes(&mut header);
            println!("FAILED (dns)");
            return;
        }
    };
    print_ip(ip);
    println!();
    let mac = match next_hop_mac(ip) {
        Some(m) => m,
        None => {
            zeroize::bytes(&mut header);
            println!("[broker] ARP failed for next hop");
            return;
        }
    };
    let result = https_get(ip, mac, port, host, path, TlsPolicy::default(), Some(&header[..total]));
    zeroize::bytes(&mut header);
    match result {
        Some((status, body_off, total)) => {
            let limit = if max_response == 0 {
                BODY_MAX
            } else {
                core::cmp::min(max_response as usize, BODY_MAX)
            };
            if total > limit {
                println!("[broker] denied: response exceeds grant byte cap of {} bytes", limit);
                return;
            }
            print_tls_info();
            let body_len = total.saturating_sub(body_off);
            println!("[broker] HTTP status: {}, body {} bytes", status, body_len);
            let show = core::cmp::min(body_len, 1024);
            let body = unsafe { &(&(*nb()).body)[body_off..body_off + show] };
            print!("[broker] body: ");
            print_untrusted(body);
            println!();
        }
        None => println!("[broker] request failed"),
    }
}

/// `tlsinfo [-k] <https-url|host>`: run a TLS 1.3 handshake and print the
/// negotiated group, cipher suite, certificate subject, and validation level.
pub fn shell_tlsinfo(args: &str) {
    let (insecure, rest) = match args.strip_prefix("-k") {
        Some(r) => (true, r.trim_start()),
        None => (false, args),
    };
    // Accept a bare host or a full https URL.
    let (host, port, path) = if rest.contains("://") {
        match parse_url_scheme(rest) {
            Some((is_tls, h, p, pa)) if is_tls => (h, p, pa),
            _ => {
                println!("[tlsinfo] bad url (expected https://host[:port]/path)");
                return;
            }
        }
    } else if proto::valid_http_host(rest) {
        (rest, 443u16, "/")
    } else {
        println!("[tlsinfo] bad host");
        return;
    };
    if !crate::session::net_allowed(host, port) {
        println!(
            "[net] denied: no network capability for {}:{} (try 'cap net host {})",
            host, port, host
        );
        return;
    }
    if !init() {
        println!("[net] device unavailable");
        return;
    }
    print!("[tlsinfo] handshaking with {}:{} ... ", host, port);
    let ip = match resolve_host(host) {
        Some(ip) => {
            print_ip(ip);
            println!();
            ip
        }
        None => {
            println!("FAILED (dns)");
            return;
        }
    };
    let mac = match next_hop_mac(ip) {
        Some(m) => m,
        None => {
            println!("[tlsinfo] ARP failed for next hop");
            return;
        }
    };
    match https_get(ip, mac, port, host, path, TlsPolicy { insecure, require_ocsp: false }, None) {
        Some((status, _off, _total)) => {
            print_tls_info();
            println!("[tlsinfo] handshake ok, server answered HTTP {}", status);
        }
        None => {
            if insecure {
                println!("[tlsinfo] handshake failed. -k relaxes the certificate check but still needs a TLS 1.3 peer that offers TLS_CHACHA20_POLY1305_SHA256 with x25519 (the bundled local self-test server provides one)");
            } else {
                println!("[tlsinfo] handshake failed");
            }
        }
    }
}

/// `resolve <name> [ns-ip]`: best-effort live DNS lookup that prints the A record.
pub fn shell_resolve(args: &str) {
    let mut it = args.split_whitespace();
    let name = match it.next() {
        Some(n) => n,
        None => {
            println!("usage: resolve <name> [nameserver-ip] [port]");
            return;
        }
    };
    if !proto::valid_dns_name(name) {
        println!("[dns] bad hostname (expected DNS labels, max 253 bytes)");
        return;
    }
    let ns = match it.next() {
        Some(s) => match parse_ipv4(s) {
            Some(ip) => ip,
            None => {
                println!("[dns] bad nameserver ip (must be dotted IPv4)");
                return;
            }
        },
        None => DEFAULT_NS,
    };
    // Optional trailing nameserver port (defaults to 53). Lets a test point the
    // resolver at a local UDP server on a non-privileged port.
    let ns_port = it.next().and_then(|p| p.parse::<u16>().ok()).unwrap_or(53);
    let ns_host = format!("{}.{}.{}.{}", ns[0], ns[1], ns[2], ns[3]);
    if !crate::session::net_allowed(&ns_host, ns_port) {
        println!(
            "[net] denied: no network capability for {}:{} (try 'cap net host {})",
            ns_host, ns_port, ns_host
        );
        return;
    }
    print!("[dns] resolving {} via ", name);
    print_ip(ns);
    print!(":{} ... ", ns_port);
    match resolve(name, ns, ns_port) {
        Some(ip) => {
            print!("A record ");
            print_ip(ip);
            println!(" (live DNS ok)");
        }
        None => println!("no answer (offline or no record); not a gate failure"),
    }
}

/// `netamnesia <url>`: fetch a payload carrying a known sentinel into the network
/// buffers, confirm it is present, wipe, then prove the sentinel is gone from the
/// whole netbuf region. This extends the amnesia proof to fetched network bytes.
pub fn shell_netamnesia(args: &str) {
    if !init() {
        println!("[net] device unavailable");
        return;
    }
    let (insecure, url) = match args.strip_prefix("-k") {
        Some(r) => (true, r.trim_start()),
        None => (false, args),
    };
    println!("[netamnesia] === proving fetched network bytes do not survive a wipe ===");
    let (is_tls, host, port, path) = match parse_url_scheme(url) {
        Some(x) => x,
        None => {
            println!("[netamnesia] bad url");
            return;
        }
    };
    if !crate::session::net_allowed(host, port) {
        println!(
            "[net] denied: no network capability for {}:{} (try 'cap net host {})",
            host, port, host
        );
        return;
    }
    let ip = match resolve_host(host) {
        Some(ip) => ip,
        None => {
            println!("[netamnesia] resolve failed");
            return;
        }
    };
    let mac = match next_hop_mac(ip) {
        Some(m) => m,
        None => {
            println!("[netamnesia] ARP failed");
            return;
        }
    };
    let result = if is_tls {
        https_get(ip, mac, port, host, path, TlsPolicy { insecure, require_ocsp: false }, None)
    } else {
        http_get(ip, mac, port, host, path, None)
    };
    if is_tls {
        println!("[netamnesia] fetched over TLS 1.3; the decrypted body lives in the wiped netbuf region");
    }
    let (status, body_off, total) = match result {
        Some(x) => x,
        None => {
            if is_tls && insecure {
                println!("[netamnesia] FAIL: TLS 1.3 handshake failed. -k relaxes the certificate check but still needs a TLS 1.3 peer that offers TLS_CHACHA20_POLY1305_SHA256 with x25519 (the bundled local self-test server provides one)");
            } else {
                println!("[netamnesia] FAIL: fetch returned no response");
            }
            return;
        }
    };
    let body_len = total.saturating_sub(body_off);
    if body_len == 0 {
        println!(
            "[netamnesia] fetch returned 0 body bytes (status {}); nothing to prove, skipping",
            status
        );
        return;
    }
    // Fingerprint the REAL fetched bytes: a contiguous slice of the actual
    // response body, taken from the netbuf `body` region where it now lives.
    // Copy it into this (live, above-SP) stack frame so the marker itself
    // survives the wipe, which only scrubs the stack below the current SP.
    let fp_len = core::cmp::min(body_len, 32);
    let mut fp = [0u8; 32];
    unsafe {
        let src = (*nb()).body.as_ptr().add(body_off);
        core::ptr::copy_nonoverlapping(src, fp.as_mut_ptr(), fp_len);
    }
    let fp = &fp[..fp_len];
    let pre = scan_netbuf(fp);
    println!(
        "[netamnesia] fetched {} body bytes (status {}); {}-byte real-body fingerprint present {} time(s) in the network buffers before wipe",
        body_len, status, fp_len, pre
    );
    if pre == 0 {
        println!("[netamnesia] FAIL: real fetched bytes not found in the netbuf region (route/buffer wrong)");
        return;
    }
    crate::wipe::wipe_and_report();
    let post = scan_netbuf(fp);
    println!(
        "[netamnesia] post-wipe scan: real-body fingerprint present {} time(s) in the network buffers",
        post
    );
    if post == 0 {
        println!("[netamnesia] PASS: real fetched network bytes scrubbed, fingerprint fully gone");
    } else {
        println!("[netamnesia] FAIL: fetched bytes survived the wipe");
    }
}

/// Shell entry: bring the NIC up (requires CAP_NET), resolve the gateway by ARP,
/// then round-trip `msg` as an ICMP echo payload and report the echoed result.
pub fn shell_roundtrip(msg: &str) {
    let gw_host = format!("{}.{}.{}.{}", GW_IP[0], GW_IP[1], GW_IP[2], GW_IP[3]);
    if !crate::session::net_allowed_host(&gw_host) {
        println!(
            "[net] denied: no host-scoped network capability for {} (try 'cap net host {})",
            gw_host, gw_host
        );
        return;
    }
    if !init() {
        println!("[net] device unavailable");
        return;
    }
    println!(
        "[net] resolving gateway {}.{}.{}.{} via ARP...",
        GW_IP[0], GW_IP[1], GW_IP[2], GW_IP[3]
    );
    let gw = match arp_resolve(GW_IP) {
        Some(g) => {
            println!(
                "[net] ARP reply: gateway is at {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} (round trip ok)",
                g[0], g[1], g[2], g[3], g[4], g[5]
            );
            g
        }
        None => {
            println!("[net] ARP round trip FAILED (no reply)");
            return;
        }
    };
    let token = msg.as_bytes();
    match icmp_echo(gw, token) {
        Some(echoed) => {
            let n = core::cmp::min(token.len(), 16);
            let ok = echoed[..n] == token[..n];
            let text = core::str::from_utf8(&echoed[..n]).unwrap_or("<binary>");
            println!(
                "[net] ICMP echo reply received: \"{}\" (payload match: {})",
                text, ok
            );
            if ok {
                println!("[net] round trip complete: sent a task and received the result back");
            }
        }
        None => println!("[net] ICMP echo round trip FAILED (no reply)"),
    }
}
