//! Agent session model: the "for agents" core of Aurora.
//!
//! An `AgentSession` is an ephemeral, capability-scoped unit of work. Starting a
//! session mints a fresh in-RAM key and an empty encrypted vault. Secrets go in
//! through the vault (stored as ciphertext), tasks run against them, messages
//! pass through a small in-RAM mailbox, and on wipe or teardown the key dies
//! first and the working RAM is scrubbed so nothing is left behind. This module
//! is the orchestration layer, the cryptographic and storage correctness lives
//! in `crypto` and `vault` (both host-tested), and the scrub itself in `wipe`.

use core::sync::atomic::{AtomicBool, Ordering};

use crate::broker::Broker;
use crate::netcap::NetGrants;
use crate::runqueue::MAX_TASKS;
use crate::sync::SpinLock;
use crate::vault::{Vault, MAX_VAL};
use crate::{entropy, kindling, mem, native_task, print, println, zeroize};

/// Hard cap on Kindling instructions per compute run: a runaway agent program
/// cannot hang the single-core kernel, it traps with a step-limit error instead.
const COMPUTE_STEP_LIMIT: u64 = 50_000_000;

/// Hard cap on the total source size of one compute run, across every line of a
/// multi-line program. A large program is rejected cleanly before it is even
/// tokenized, so it cannot OOM the kernel heap: the lexer expands each source byte
/// into a ~40-byte token, so the token vector for the input plus its growth
/// headroom must fit well inside the 4 MiB kernel heap. The shell caps its
/// multi-line accumulation at the same ceiling so the input never piles up in RAM.
pub const MAX_COMPUTE_BYTES: usize = 16 * 1024;

// Capabilities an agent session can hold. CAP_NET is grantable but off by
// default; scoped host grants are available separately through netcap.
pub const CAP_VAULT: u32 = 1 << 0;
pub const CAP_COMPUTE: u32 = 1 << 1;
pub const CAP_MSG: u32 = 1 << 2;
pub const CAP_TIME: u32 = 1 << 3;
pub const CAP_NET: u32 = 1 << 4;
pub const CAP_NET_SCOPED: u32 = 1 << 5;

const DEFAULT_CAPS: u32 = CAP_VAULT | CAP_COMPUTE | CAP_MSG | CAP_TIME;
// CAP_NET is grantable but off by default: the trace-free posture holds unless a
// session explicitly asks for the network, and it can be revoked again.
const GRANTABLE: u32 = DEFAULT_CAPS | CAP_NET;

const MSG_SLOTS: usize = 8;
const MSG_MAX: usize = 64;

struct Mailbox {
    buf: [[u8; MSG_MAX]; MSG_SLOTS],
    len: [usize; MSG_SLOTS],
    head: usize,
    tail: usize,
    count: usize,
}

impl Mailbox {
    const fn new() -> Self {
        Self {
            buf: [[0; MSG_MAX]; MSG_SLOTS],
            len: [0; MSG_SLOTS],
            head: 0,
            tail: 0,
            count: 0,
        }
    }
    fn push(&mut self, m: &[u8]) -> bool {
        if self.count == MSG_SLOTS {
            return false;
        }
        let n = core::cmp::min(m.len(), MSG_MAX);
        self.buf[self.tail][..n].copy_from_slice(&m[..n]);
        self.len[self.tail] = n;
        self.tail = (self.tail + 1) % MSG_SLOTS;
        self.count += 1;
        true
    }
    fn pop(&mut self, out: &mut [u8]) -> Option<usize> {
        if self.count == 0 {
            return None;
        }
        let n = self.len[self.head];
        // A user-supplied receive capacity is not a promise that the next
        // message fits. Leave the queue untouched on a short buffer instead of
        // letting the slice index panic the kernel.
        if out.len() < n {
            return None;
        }
        out[..n].copy_from_slice(&self.buf[self.head][..n]);
        // Scrub the slot as it leaves the mailbox.
        zeroize::bytes(&mut self.buf[self.head]);
        self.len[self.head] = 0;
        self.head = (self.head + 1) % MSG_SLOTS;
        self.count -= 1;
        Some(n)
    }
    fn clear(&mut self) {
        for slot in self.buf.iter_mut() {
            zeroize::bytes(slot);
        }
        self.len = [0; MSG_SLOTS];
        self.head = 0;
        self.tail = 0;
        self.count = 0;
    }
}

struct SessionState {
    active: bool,
    id: u64,
    caps: u32,
    mails: [Mailbox; MAX_TASKS],
    broker: Broker,
    net_grants: NetGrants,
}

static SESSION: SpinLock<SessionState> = SpinLock::new(SessionState {
    active: false,
    id: 0,
    caps: 0,
    mails: [const { Mailbox::new() }; MAX_TASKS],
    broker: Broker::new(),
    net_grants: NetGrants::new(),
});

static VAULT: SpinLock<Option<Vault<'static>>> = SpinLock::new(None);

fn vault_region() -> &'static mut [u8] {
    // Single-core kernel: at most one Vault exists at a time (the previous one is
    // dropped or None before a new one is built), so reconstructing the region
    // slice here does not create a live alias.
    unsafe { mem::vault_region_slice() }
}

// Peers must never acquire SESSION with IRQs masked while CPU 0 initiates a wipe.
static TIME_GRANTED: AtomicBool = AtomicBool::new(false);

pub fn time_granted() -> bool {
    TIME_GRANTED.load(Ordering::Acquire)
}

/// Start a new agent session: fresh key, empty encrypted vault, default caps.
pub fn start() -> u64 {
    // A fresh session is also an end-of-session boundary. Replacing an active
    // session must not silently orphan its key or its un-zeroed heap state.
    if is_active() {
        let r = crate::wipe::wipe();
        println!(
            "[wipe] prior session scrubbed before restart: {} bytes in {} cycles",
            r.bytes, r.cycles
        );
    }

    crate::smp::resume_session();
    let mut key = entropy::session_key();
    {
        // Drop any prior vault (releasing its &'static mut to the region) BEFORE
        // building the new one, so the fresh &mut from vault_region() is never
        // live alongside the old one. Evaluating Vault::new() inline in the
        // assignment would hold two &mut to the same bytes at once (UB).
        let mut g = VAULT.lock();
        let _ = g.take();
        *g = Some(Vault::new(vault_region(), key));
        crate::zeroize::bytes(&mut key);
    }
    let mut s = SESSION.lock();
    s.id += 1;
    s.active = true;
    s.caps = DEFAULT_CAPS;
    TIME_GRANTED.store(s.caps & CAP_TIME != 0, Ordering::Release);
    for mail in s.mails.iter_mut() {
        mail.clear();
    }
    s.broker.clear();
    s.net_grants.clear();
    let id = s.id;
    println!(
        "[session] started id={} key=32B (RAM-only) caps={:#06b}",
        id, s.caps
    );
    println!("[entropy] source: {}", entropy::source_name());
    id
}

pub fn is_active() -> bool {
    SESSION.lock().active
}

pub fn current_id() -> u64 {
    SESSION.lock().id
}

/// Bind vault key `key` to a single HTTPS host and port so the kernel can use
/// the secret on the caller's behalf without revealing it. The secret must exist
/// in the active vault and the session must hold CAP_VAULT.
pub fn grant_secret_use(
    key: &str,
    host: &str,
    port: u16,
    path: Option<&str>,
    max_response: Option<u32>,
) -> bool {
    let mut s = SESSION.lock();
    if !s.active || (s.caps & CAP_VAULT) == 0 {
        return false;
    }
    let exists = {
        let g = VAULT.lock();
        g.as_ref().map(|v| v.has_key(key)).unwrap_or(false)
    };
    if !exists {
        return false;
    }
    s.broker.grant_with_limit(key, host, port, path, max_response)
}

pub fn revoke_secret_use(key: &str) -> bool {
    let mut s = SESSION.lock();
    s.active && s.broker.revoke(key)
}

/// Decrypt a secret only after the host-bound grant has authorized this
/// destination. Caller owns `out` and must zeroize it after the request.
pub fn copy_authorized_secret(
    key: &str,
    host: &str,
    port: u16,
    path: &str,
    out: &mut [u8; MAX_VAL],
) -> Option<(usize, u32)> {
    let s = SESSION.lock();
    // The caller performs the host/port network authorization (broad CAP_NET or
    // the scoped CAP_NET_SCOPED grant) before calling this. Here we require only
    // the vault capability and the exact secret-use grant.
    if !s.active || (s.caps & CAP_VAULT) == 0 {
        return None;
    }
    let limit = s.broker.response_limit(key, host, port, path)?;
    let g = VAULT.lock();
    g.as_ref()?.get(key, out).map(|n| (n, limit))
}

pub(crate) fn has_cap(cap: u32) -> bool {
    let s = SESSION.lock();
    s.active && (s.caps & cap != 0)
}

/// Request a capability for the current session. CAP_NET is always denied.
pub fn request_capability(cap: u32) -> bool {
    let mut s = SESSION.lock();
    if !s.active {
        println!("[cap] denied: no active session");
        return false;
    }
    if cap & !GRANTABLE != 0 {
        println!("[cap] denied: {:#07b} is not grantable", cap);
        return false;
    }
    s.caps |= cap;
    TIME_GRANTED.store(s.caps & CAP_TIME != 0, Ordering::Release);
    println!(
        "[cap] granted {:#07b}, session caps now {:#07b}",
        cap, s.caps
    );
    true
}

/// Revoke a capability from the current session (CAP_NET is revocable).
pub fn revoke_capability(cap: u32) -> bool {
    let mut s = SESSION.lock();
    if !s.active {
        println!("[cap] no active session");
        return false;
    }
    s.caps &= !cap;
    TIME_GRANTED.store(s.caps & CAP_TIME != 0, Ordering::Release);
    if cap & CAP_NET != 0 {
        // "cap revoke net" means both the broad capability and every scoped
        // host grant. Also drop secret-use grants so regranting net cannot
        // resurrect old broker authorizations.
        s.caps &= !CAP_NET_SCOPED;
        s.net_grants.clear();
        s.broker.clear();
    }
    if cap & CAP_VAULT != 0 {
        s.broker.clear();
    }
    println!(
        "[cap] revoked {:#07b}, session caps now {:#07b}",
        cap, s.caps
    );
    true
}

/// Grant host-scoped network access to one exact host and port. This sets only
/// CAP_NET_SCOPED, not the broad CAP_NET bit. The host is matched ASCII
/// case-insensitively (DNS names); portless ICMP uses `net_allowed_host`.
pub fn grant_net_host(host: &str, port: u16) -> bool {
    let mut s = SESSION.lock();
    if !s.active {
        return false;
    }
    if s.net_grants.grant(host, port) {
        s.caps |= CAP_NET_SCOPED;
        true
    } else {
        false
    }
}

/// True when a host/port network operation is allowed: either the broad CAP_NET
/// capability is held, or a scoped grant matches host and port exactly.
pub fn net_allowed(host: &str, port: u16) -> bool {
    let s = SESSION.lock();
    if !s.active {
        return false;
    }
    if s.caps & CAP_NET != 0 {
        return true;
    }
    s.caps & CAP_NET_SCOPED != 0 && s.net_grants.contains(host, port)
}

/// True for a portless host operation (ICMP echo): broad CAP_NET or any scoped
/// grant to that host, regardless of the grant's port.
pub fn net_allowed_host(host: &str) -> bool {
    let s = SESSION.lock();
    if !s.active {
        return false;
    }
    if s.caps & CAP_NET != 0 {
        return true;
    }
    s.caps & CAP_NET_SCOPED != 0 && s.net_grants.contains_host(host)
}

#[cfg(feature = "health-experiment")]
pub fn provision(key: &str, value: &[u8]) -> bool {
    if !has_cap(CAP_VAULT) {
        return false;
    }
    let mut scratch = crate::zeroize::Zeroizing::new([0u8; MAX_VAL]);
    VAULT.lock().as_mut().is_some_and(|v| v.put(key, value, &mut scratch[..]).is_ok())
}

/// Store a secret in the encrypted vault. Prints the ciphertext, never the value.
pub fn vault_put(key: &str, val: &[u8]) -> bool {
    if !has_cap(CAP_VAULT) {
        println!("[vault] denied: session inactive or missing CAP_VAULT");
        return false;
    }
    let mut g = VAULT.lock();
    let v = match g.as_mut() {
        Some(v) => v,
        None => {
            println!("[vault] no vault");
            return false;
        }
    };
    let mut ct = [0u8; MAX_VAL];
    match v.put(key, val, &mut ct) {
        Ok(n) => {
            print!("[vault] put '{}' -> {} bytes ciphertext: ", key, n);
            for b in &ct[..n] {
                print!("{:02x}", b);
            }
            println!(" (encrypted, RAM-only)");
            true
        }
        Err(e) => {
            println!("[vault] put '{}' failed: {:?}", key, e);
            false
        }
    }
}

/// Retrieve and decrypt a secret, printing the plaintext.
pub fn vault_get(key: &str) -> bool {
    if !has_cap(CAP_VAULT) {
        println!("[vault] denied: session inactive or missing CAP_VAULT");
        return false;
    }
    let g = VAULT.lock();
    let v = match g.as_ref() {
        Some(v) => v,
        None => {
            println!("[vault] no vault");
            return false;
        }
    };
    let mut out = [0u8; MAX_VAL];
    let found = match v.get(key, &mut out) {
        Some(n) => {
            let text = core::str::from_utf8(&out[..n]).unwrap_or("<binary>");
            println!("[vault] get '{}' -> \"{}\" (decrypted)", key, text);
            true
        }
        None => {
            println!("[vault] get '{}' -> not found", key);
            false
        }
    };
    // Scrub the decrypted plaintext off the stack the instant it is shown, so a
    // read secret does not outlive the call on the kernel stack.
    zeroize::bytes(&mut out);
    found
}

/// List the keys currently held (names only, values stay encrypted).
pub fn vault_list() {
    let g = VAULT.lock();
    match g.as_ref() {
        Some(v) => {
            print!("[vault] {} record(s):", v.len());
            v.for_each_key(|k| {
                print!(" {}", core::str::from_utf8(k).unwrap_or("?"));
            });
            println!();
        }
        None => println!("[vault] empty (no active session)"),
    }
}

/// Send a message into the session mailbox.
pub fn msg_send(m: &[u8]) -> bool {
    if !has_cap(CAP_MSG) {
        println!("[msg] denied: missing CAP_MSG");
        return false;
    }
    let id = crate::sched::current_id();
    if id >= MAX_TASKS {
        return false;
    }
    let ok = SESSION.lock().mails[id].push(m);
    if ok {
        println!("[msg] queued {} bytes", m.len());
    } else {
        println!("[msg] mailbox full");
    }
    ok
}

/// Receive a message from the calling task's own mailbox into `out`.
/// A buffer shorter than the queued message is rejected without dequeuing.
pub fn msg_recv(out: &mut [u8]) -> Option<usize> {
    if !has_cap(CAP_MSG) {
        return None;
    }
    let id = crate::sched::current_id();
    if id >= MAX_TASKS {
        return None;
    }
    SESSION.lock().mails[id].pop(out)
}

/// Drop the mailbox left behind by an exited task (called by the scheduler).
pub fn clear_task_mailbox(id: usize) {
    if id < MAX_TASKS {
        let mut s = SESSION.lock();
        if s.active {
            s.mails[id].clear();
        }
    }
}

/// Run a named ephemeral agent task against the session, then scrub its scratch.
pub fn run_task(name: &str) -> bool {
    if !is_active() {
        println!("[agent] denied: start a session first");
        return false;
    }
    // The task name may carry an argument, e.g. "sum 1000".
    let mut toks = name.split_whitespace();
    let task = toks.next().unwrap_or("");
    let arg = toks.next();
    println!("[agent] run '{}'", task);
    // All task working memory lives in this scratch buffer, scrubbed on the way
    // out so the task leaves nothing behind.
    let mut scratch = [0u8; 256];
    let known = match task {
        "hello" => {
            let s = b"hello from an ephemeral agent task";
            scratch[..s.len()].copy_from_slice(s);
            println!(
                "  -> {}",
                core::str::from_utf8(&scratch[..s.len()]).unwrap()
            );
            true
        }
        "sum" => {
            // Parameterized: `run sum <n>` sums 1..=n (defaults to 100). This runs
            // as native EL1 code with no VM step limit, so the argument is validated
            // and the work is bounded: a malformed argument returns a clean error,
            // and the summation never loops more than NATIVE_TASK_WORK_LIMIT times.
            // Below the cap the original wrapping loop runs unchanged. At or above
            // it the closed form gives the identical wrapping answer instantly, so
            // even `run sum 18446744073709551615` returns at once instead of hanging.
            match native_task::parse_count_arg(arg, 100) {
                Ok(n) => {
                    let acc = if n <= native_task::NATIVE_TASK_WORK_LIMIT {
                        let mut a: u64 = 0;
                        for i in 1..=n {
                            a = a.wrapping_add(i);
                        }
                        a
                    } else {
                        native_task::triangular_sum(n)
                    };
                    scratch[..8].copy_from_slice(&acc.to_le_bytes());
                    println!("  -> sum(1..={}) = {}", n, acc);
                    true
                }
                Err(native_task::ArgError::Malformed) => {
                    println!("  -> argument too large or invalid (expected a number 0..=u64::MAX)");
                    true
                }
            }
        }
        "vault-demo" => {
            if has_cap(CAP_VAULT) {
                vault_put("task-secret", b"ephemeral-value-42");
                vault_get("task-secret");
                true
            } else {
                println!("  -> missing CAP_VAULT");
                true
            }
        }
        "caps" => {
            let c = SESSION.lock().caps;
            println!(
                "  -> caps = {:#07b} (bit0 vault, bit1 compute, bit2 msg, bit3 time, bit4 net)",
                c
            );
            println!("  -> CAP_NET is off by default; grant it with 'cap net', revoke with 'cap revoke net'");
            true
        }
        _ => {
            println!("  -> unknown task (try: hello, sum, vault-demo, caps)");
            false
        }
    };
    // No-trace teardown of this task's scratch.
    zeroize::bytes(&mut scratch);
    if known {
        println!("[agent] task '{}' done, scratch scrubbed", task);
    }
    known
}

/// Run a Kindling program inside the current session, gated by CAP_COMPUTE.
/// This is Aurora's general in-OS compute surface: a from-scratch sandboxed
/// bytecode interpreter with no file, network, or system access. Its output is
/// printed and its final produced value is shown. The program text is borrowed
/// from the shell line buffer; the full `wipe` scrubs the heap, but this command
/// makes no separate per-invocation source-scrub claim.
pub fn compute(src: &str) -> bool {
    if !has_cap(CAP_COMPUTE) {
        println!("[compute] denied: session inactive or missing CAP_COMPUTE");
        return false;
    }
    if src.len() > MAX_COMPUTE_BYTES {
        println!(
            "[compute] error: program too large (over {} bytes)",
            MAX_COMPUTE_BYTES
        );
        return false;
    }
    // Convenience: a bare expression like `compute 40 + 2` is not a valid
    // statement on its own, so terminate it with `;` when the source does not
    // already end in a statement terminator. Multi-line programs (ending in `;`
    // or `}`) are left untouched.
    let trimmed = src.trim();
    let needs_semi = !trimmed.is_empty() && !trimmed.ends_with(';') && !trimmed.ends_with('}');
    let owned;
    let effective: &str = if needs_semi {
        owned = alloc::format!("{};", trimmed);
        &owned
    } else {
        src
    };
    println!(
        "[compute] running {} bytes of Kindling in-session (CAP_COMPUTE, sandboxed, RAM-only)",
        effective.len()
    );
    let ok = match kindling::run_source(effective, COMPUTE_STEP_LIMIT) {
        Ok(r) => {
            if !r.output.is_empty() {
                // Program `print` output, verbatim.
                print!("{}", r.output);
            }
            println!("  -> {}", kindling::outcome_str(&r.value));
            true
        }
        Err(e) => {
            println!("[compute] error: {}", e);
            false
        }
    };
    // The interpreter's dynamic values and the borrowed source are in the
    // session heap/line buffer, which a full `wipe` scrubs. There is no
    // dedicated compute scratch to zero, so do not emit a false scrub claim.
    if ok {
        println!("[compute] done");
    }
    ok
}

// --- teardown / wipe seams (called by `wipe`) --------------------------------

/// Zero the session key. The first action of any wipe. Returns bytes zeroed.
pub fn zero_key_first() -> usize {
    let mut g = VAULT.lock();
    match g.as_mut() {
        Some(v) => v.zero_key(),
        None => 0,
    }
}

/// Zero the session key WITHOUT taking the VAULT lock. For the forced panic/fault
/// wipe only: a fault taken mid-vault-operation may already hold this lock, and a
/// single core re-taking it would deadlock. Returns bytes zeroed.
///
/// # Safety
/// Caller must guarantee no concurrent VAULT access (the halting fault path).
pub unsafe fn zero_key_forced() -> usize {
    match VAULT.force_access().as_mut() {
        Some(v) => v.zero_key(),
        None => 0,
    }
}

/// Drop the vault handle and mark the session torn down. The region bytes are
/// scrubbed separately by `wipe`; this just forgets the metadata and mailbox.
pub fn teardown() {
    *VAULT.lock() = None;
    let mut s = SESSION.lock();
    s.active = false;
    s.caps = 0;
    TIME_GRANTED.store(false, Ordering::Release);
    for mail in s.mails.iter_mut() {
        mail.clear();
    }
    s.broker.clear();
    s.net_grants.clear();
}

/// Lock-free variant for the fatal/panic wipe path. Any vault/session lock may
/// be the one the faulting context already holds, so this uses the same forced
/// access convention as `zero_key_forced`. The vault region itself is scrubbed
/// by the wipe caller.
///
/// # Safety
/// Must only run from the single-core halting wipe path with no concurrent
/// session/vault access.
pub unsafe fn wipe_state_forced() {
    *VAULT.force_access() = None;
    let s = SESSION.force_access();
    s.active = false;
    s.id = 0;
    s.caps = 0;
    TIME_GRANTED.store(false, Ordering::Release);
    for mail in s.mails.iter_mut() {
        mail.clear();
    }
    s.broker.clear();
    s.net_grants.clear();
}
