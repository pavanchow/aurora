//! Signed, ephemeral EL0 workloads submitted by the host over the shell.
//!
//! Wire format (all integers little-endian):
//!   signed message = "AURBNDL2" || code_len:u32 || data_len:u32 || entry:u32 || not_before:u64 || not_after:u64 || code || data
//!   parallel       = replace magic with "AURPAR01" and entry with the exact CPU mask
//!   command        = bundle <not-before-unix> <not-after-unix> <64-byte signature hex> <code hex> [<data hex>|-]
//! The 32-byte Ed25519 public key is compiled only in `test-anchors` builds; the
//! private key is a test key under `scripts/tls-testchain/bundle.key`. A production
//! provisioner must replace both. The signature covers lengths and entry too, so
//! a code/data swap cannot be replayed. A SHA-256 thumbprint prevents exact
//! replay within one boot/session; wipe clears that set.
//!
//! Code becomes one EL0 address space with its own code/data/stack frames, runs
//! with the normal default syscall allowlist, then exits or is killed. Task exit
//! destroys the address space and its frames; nothing persists in the vault.

use crate::aspace;
use crate::{ed25519, println, sched, session, sha2, syscall, zeroize};

pub const MAX_CODE: usize = 1024;
pub const MAX_DATA: usize = 512;
const MAGIC: &[u8; 8] = b"AURBNDL2";
const PARALLEL_MAGIC: &[u8; 8] = b"AURPAR01";
const SIG_LEN: usize = 64;
const RECORD_HEADER: usize = 36;
const USED_MAX: usize = 8;

#[cfg(feature = "test-anchors")]
const BUNDLE_PUBKEY: [u8; 32] = [
    0x47, 0x04, 0xe6, 0x78, 0x7d, 0xbf, 0x6f, 0xae, 0xa5, 0xdf, 0x79, 0xb0, 0xf5, 0x05, 0x99, 0x4f,
    0xfb, 0x51, 0x34, 0x6c, 0x5d, 0x94, 0xb7, 0xb7, 0x2e, 0xe3, 0xc8, 0x28, 0xb6, 0xdd, 0x5c, 0x1d,
];

static mut USED: [[u8; 32]; USED_MAX] = [[0; 32]; USED_MAX];
static mut USED_N: usize = 0;

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex(s: &str, out: &mut [u8]) -> Option<usize> {
    if s.is_empty() {
        return Some(0);
    }
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) || b.len() / 2 > out.len() {
        return None;
    }
    for (i, pair) in b.as_chunks::<2>().0.iter().enumerate() {
        out[i] = (hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?;
    }
    Some(b.len() / 2)
}

#[cfg(feature = "test-anchors")]
fn bundle_key() -> Option<&'static [u8; 32]> {
    Some(&BUNDLE_PUBKEY)
}

#[cfg(not(feature = "test-anchors"))]
fn bundle_key() -> Option<&'static [u8; 32]> {
    None
}

fn was_used(digest: &[u8; 32]) -> bool {
    unsafe {
        let used = core::ptr::addr_of!(USED) as *const [u8; 32];
        for i in 0..USED_N {
            if &*used.add(i) == digest {
                return true;
            }
        }
        false
    }
}

fn remember(digest: &[u8; 32]) -> bool {
    unsafe {
        if USED_N >= USED_MAX {
            return false;
        }
        let dst = (core::ptr::addr_of_mut!(USED) as *mut u8).add(USED_N * 32);
        core::ptr::copy_nonoverlapping(digest.as_ptr(), dst, 32);
        USED_N += 1;
        true
    }
}

/// Release a tentative reservation when no task was created. `remember` appends
/// (and we have not yielded since), so the entry must be the last one.
fn unreserve(digest: &[u8; 32]) {
    unsafe {
        if USED_N == 0 {
            return;
        }
        let last = (core::ptr::addr_of!(USED) as *const [u8; 32]).add(USED_N - 1);
        if &*last == digest {
            zeroize::bytes(core::slice::from_raw_parts_mut(
                (core::ptr::addr_of_mut!(USED) as *mut u8).add((USED_N - 1) * 32),
                32,
            ));
            USED_N -= 1;
        }
    }
}

/// Forget which bundle thumbprints were used. Called from both wipe paths; the
/// digest is hashed metadata, not a secret, but an ephemeral session must not
/// carry leftover policy either.
pub fn on_wipe() {
    unsafe {
        let p = core::ptr::addr_of_mut!(USED) as *mut u8;
        zeroize::bytes(core::slice::from_raw_parts_mut(p, USED_MAX * 32));
        USED_N = 0;
    }
}

/// Shell entry: verify, load into a fresh EL0 space, run, and let exit/wipe
/// destroy the pages. `bundle` is only enabled with a compiled trust key.
pub fn shell_run(args: &str) {
    submit(args, Mode::Serial)
}

pub enum Mode {
    Serial,
    Parallel,
    Team,
    Task,
}

pub struct VerifiedTask<'a> {
    mask: u32,
    code: &'a [u8],
    data: &'a [u8],
}

impl<'a> VerifiedTask<'a> {
    pub fn into_parts(self) -> (u32, &'a [u8], &'a [u8]) {
        (self.mask, self.code, self.data)
    }
}

// The verified input is consumed once by the pinned worker loader.
pub struct VerifiedParallel<'a> {
    mask: u32,
    team: bool,
    code: &'a [u8],
    data: &'a [u8],
}

impl<'a> VerifiedParallel<'a> {
    pub fn is_team(&self) -> bool {
        self.team
    }

    pub fn into_parts(self) -> (u32, &'a [u8], &'a [u8], bool) {
        (self.mask, self.code, self.data, self.team)
    }
}

pub fn submit(args: &str, mode: Mode) {
    let parallel = (!matches!(mode, Mode::Serial)).then(crate::smp::running_mask);
    let team = matches!(mode, Mode::Team);
    if !matches!(mode, Mode::Task) && crate::smp::tasks::active() {
        println!("[bundle] denied: reap independent tasks first");
        return;
    }
    let Some(pubkey) = bundle_key() else {
        println!("[bundle] denied: this build has no bundle trust key");
        return;
    };
    if !session::is_active() {
        println!("[bundle] denied: start an agent session first");
        return;
    }
    let mut it = args.split_whitespace();
    let not_before_s = match it.next() {
        Some(x) => x,
        None => {
            println!("usage: bundle <not-before-unix> <not-after-unix> <64-byte-signature-hex> <code-hex> [data-hex|-]");
            return;
        }
    };
    let not_after_s = match it.next() {
        Some(x) => x,
        None => {
            println!("usage: bundle <not-before-unix> <not-after-unix> <64-byte-signature-hex> <code-hex> [data-hex|-]");
            return;
        }
    };
    let sig_s = match it.next() {
        Some(x) => x,
        None => {
            println!("usage: bundle <not-before-unix> <not-after-unix> <64-byte-signature-hex> <code-hex> [data-hex|-]");
            return;
        }
    };
    let code_s = match it.next() {
        Some(x) => x,
        None => {
            println!("usage: bundle <not-before-unix> <not-after-unix> <64-byte-signature-hex> <code-hex> [data-hex|-]");
            return;
        }
    };
    let data_s = it.next().unwrap_or("-");
    if it.next().is_some() {
        println!("usage: bundle <not-before-unix> <not-after-unix> <64-byte-signature-hex> <code-hex> [data-hex|-]");
        return;
    }
    let not_before = match not_before_s.parse::<u64>() {
        Ok(n) => n,
        Err(_) => {
            println!("[bundle] rejected: invalid not-before time");
            return;
        }
    };
    let not_after = match not_after_s.parse::<u64>() {
        Ok(n) => n,
        Err(_) => {
            println!("[bundle] rejected: invalid not-after time");
            return;
        }
    };
    if not_after == 0 || not_after < not_before {
        println!("[bundle] rejected: invalid validity window");
        return;
    }
    let mut sig = [0u8; SIG_LEN];
    let mut code = zeroize::Zeroizing::new([0u8; MAX_CODE]);
    let mut data = zeroize::Zeroizing::new([0u8; MAX_DATA]);
    let sig_len = match decode_hex(sig_s, &mut sig) {
        Some(n) if n == SIG_LEN => n,
        _ => {
            println!("[bundle] rejected: signature must be 64 bytes of hex");
            return;
        }
    };
    let code_len = match decode_hex(code_s, &mut code[..]) {
        Some(n) if n >= 4 && n.is_multiple_of(4) && n <= MAX_CODE => n,
        _ => {
            println!(
                "[bundle] rejected: code must be 4-byte aligned, 4..={} bytes",
                MAX_CODE
            );
            return;
        }
    };
    let data_len = if data_s == "-" {
        0
    } else {
        match decode_hex(data_s, &mut data[..]) {
            Some(n) if n <= MAX_DATA => n,
            _ => {
                println!(
                    "[bundle] rejected: data must be <= {} bytes of hex",
                    MAX_DATA
                );
                return;
            }
        }
    };

    let mut signed = zeroize::Zeroizing::new([0u8; RECORD_HEADER + MAX_CODE + MAX_DATA]);
    let magic = match mode {
        Mode::Task => b"AURTASK1",
        Mode::Team => b"AURTEAM1",
        Mode::Parallel => PARALLEL_MAGIC,
        Mode::Serial => MAGIC,
    };
    signed[..8].copy_from_slice(magic);
    signed[8..12].copy_from_slice(&(code_len as u32).to_le_bytes());
    signed[12..16].copy_from_slice(&(data_len as u32).to_le_bytes());
    signed[16..20].copy_from_slice(&parallel.unwrap_or(0).to_le_bytes());
    // The fixture puts the freshness window directly after the header.
    signed[20..28].copy_from_slice(&not_before.to_le_bytes());
    signed[28..36].copy_from_slice(&not_after.to_le_bytes());
    let now = match crate::rtc::now_unix() {
        Some(n) => n,
        None => {
            println!("[bundle] rejected: system clock unavailable for freshness check");
            return;
        }
    };
    if now < not_before || now > not_after {
        println!("[bundle] rejected: signed bundle is outside its validity window");
        return;
    }
    signed[36..36 + code_len].copy_from_slice(&code[..code_len]);
    signed[36 + code_len..36 + code_len + data_len].copy_from_slice(&data[..data_len]);
    let mlen = 36 + code_len + data_len;
    let mut sig_arr = [0u8; SIG_LEN];
    sig_arr.copy_from_slice(&sig[..sig_len]);

    if !ed25519::verify(pubkey, &signed[..mlen], &sig_arr) {
        zeroize::bytes(&mut sig);
        println!("[bundle] rejected: signature did not verify");
        return;
    }
    let digest = sha2::sha256(&signed[..mlen]);
    if was_used(&digest) {
        zeroize::bytes(&mut sig);
        println!("[bundle] rejected: this exact signed bundle was already used");
        return;
    }
    // Reserve the replay slot before any task/aspace is created. Previously a
    // full table still spawned the workload and merely printed a note, making
    // every later bundle replayable without limit.
    if !remember(&digest) {
        zeroize::bytes(&mut sig);
        println!("[bundle] rejected: replay table is full");
        return;
    }

    if let Some(mask) = parallel {
        if matches!(mode, Mode::Task) {
            let image = VerifiedTask {
                mask,
                code: &code[..code_len],
                data: &data[..data_len],
            };
            if let Some(id) = crate::smp::tasks::spawn(image) {
                println!("[task] spawned id={}", id);
            } else {
                unreserve(&digest);
                println!("[task] denied");
            }
            return;
        }
        let input = VerifiedParallel {
            mask,
            team,
            code: &code[..code_len],
            data: &data[..data_len],
        };
        let Some(report) = crate::smp::users::bundle(input) else {
            unreserve(&digest);
            println!("[parallel] denied");
            return;
        };
        println!(
            "[parallel] {} ok={:#x} failed={:#x} fault={:#x} timeout={:#x}",
            if team { "team" } else { "bundle" },
            report.ok, report.failed, report.fault, report.timeout
        );
        return;
    }
    let aid = match aspace::create() {
        Some(id) => id,
        None => {
            unreserve(&digest);
            println!("[bundle] rejected: no free address space");
            return;
        }
    };
    if !aspace::write_code_bytes(aid, &code[..code_len])
        || !aspace::write_data(aid, &data[..data_len])
    {
        aspace::destroy(aid);
        unreserve(&digest);
        println!("[bundle] rejected: could not stage code/data");
        return;
    }
    let synced = crate::exceptions::without_irqs(|| {
        if !aspace::activate(aid) {
            return false;
        }
        aspace::sync_code_icache();
        aspace::deactivate();
        true
    });
    if !synced {
        aspace::destroy(aid);
        unreserve(&digest);
        println!("[bundle] rejected: could not synchronise the new code");
        return;
    }
    let sid = match sched::spawn_user_with_caps(
        aid,
        aspace::code_va(),
        aspace::stack_top_va(),
        aspace::data_va(),
        data_len,
        0,
        crate::session::CAP_TIME,
    ) {
        Some(id) => id,
        None => {
            aspace::destroy(aid);
            unreserve(&digest);
            println!("[bundle] rejected: no free task slot");
            return;
        }
    };
    // The bundle task is runnable from this point. A timer preemption while
    // this UART-formatting println! holds the UART lock would let the task's
    // first SYS_WRITE deadlock on that lock. Mask IRQs across the report, then
    // go straight into the yield loop whose scheduler checks also mask IRQs.
    crate::exceptions::without_irqs(|| {
        println!(
            "[bundle] signature verified; EL0 task {} started (code {}B, data {}B, aspace {})",
            sid, code_len, data_len, aid
        );
    });
    // A signed bundle is arbitrary EL0 code. Bound how long the host waits for
    // it so a looping workload cannot make the console unreachable forever.
    let start_ticks = crate::timer::ticks();
    const BUNDLE_TIMEOUT_TICKS: u64 = 10 * 100; // 10 seconds at 100 Hz
    let mut timed_out = false;
    while sched::runnable_count() > 1 {
        if crate::timer::ticks().wrapping_sub(start_ticks) > BUNDLE_TIMEOUT_TICKS {
            timed_out = true;
            break;
        }
        syscall::sys_yield();
    }
    if timed_out {
        let killed = sched::kill_task(sid);
        println!(
            "[bundle] workload timed out after {} ticks; killed={}",
            BUNDLE_TIMEOUT_TICKS, killed
        );
        return;
    }
    println!("[bundle] workload exited; its EL0 address space was destroyed");
}
