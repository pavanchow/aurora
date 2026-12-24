//! The amnesia proof: Aurora's core correctness claim, run in the boot test.
//!
//! It writes a distinctive sentinel byte pattern into the session RAM (both the
//! encrypted vault and, raw, across the physical frame pool), confirms the
//! sentinel is present, triggers a full `wipe`, then scans every byte of managed
//! session RAM and asserts the sentinel plaintext appears zero times. It also
//! checks the persistence guard reported zero durable writes. This is what makes
//! "leaves nothing behind" a measured fact rather than a slogan.

use crate::{mem, persistence, println, session, shell, wipe};

/// A distinctive plaintext marker that must never survive a wipe.
const SENTINEL: &[u8] = b"AURORA_SENTINEL_DO_NOT_PERSIST_7f3a9c";

#[inline]
fn sp_now() -> usize {
    let v: usize;
    unsafe { core::arch::asm!("mov {}, sp", out(reg) v, options(nomem, nostack)) };
    v
}

/// Count non-overlapping-safe occurrences of `needle` in `[start, end)`.
fn scan(start: usize, end: usize, needle: &[u8]) -> u64 {
    let n = needle.len();
    if n == 0 || end <= start || end - start < n {
        return 0;
    }
    let first = needle[0];
    let mut count = 0u64;
    let mut p = start;
    let last = end - n;
    while p <= last {
        // Fast path: skip until the first byte matches.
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

#[derive(Clone, Copy)]
pub struct Residue {
    pub vault: u64,
    pub frames: u64,
    pub netbuf: u64,
    pub heap: u64,
    pub stack: u64,
    pub estack: u64,
    pub task_stacks: u64,
    pub history: u64,
}

impl Residue {
    pub fn total(self) -> u64 {
        self.vault
            + self.frames
            + self.netbuf
            + self.heap
            + self.stack
            + self.estack
            + self.task_stacks
            + self.history
    }
}

/// Count a runtime secret across every memory class the kernel is responsible
/// for after a wipe. This is the end-to-end checker used by the `residue`
/// command: unlike the boot proof it runs after typing a secret through the
/// actual shell, so it covers the heap/line/history paths as well.
pub fn scan_all(needle: &[u8]) -> Residue {
    let (vs, ve) = mem::vault_region_range();
    let (fs, fe) = mem::frame_pool_range();
    let (ns, ne) = mem::netbuf_region_range();
    let (hs, he) = mem::heap_region_range();
    let (sb, _) = mem::stack_region_range();
    let se = sp_now().saturating_sub(256) & !0xF;
    let (es, ee) = mem::estack_region_range();
    let (ts, te) = crate::sched::task_stack_region();
    Residue {
        vault: scan(vs, ve, needle),
        frames: scan(fs, fe, needle),
        netbuf: scan(ns, ne, needle),
        heap: scan(hs, he, needle),
        stack: if se > sb { scan(sb, se, needle) } else { 0 },
        estack: scan(es, ee, needle),
        task_stacks: scan(ts, te, needle),
        history: shell::history_count(needle),
    }
}

/// Fill a 4 KiB window at `addr` with repeated sentinel copies.
fn plant(addr: usize) {
    let n = SENTINEL.len();
    let mut off = 0;
    while off + n <= 4096 {
        for (i, &b) in SENTINEL.iter().enumerate() {
            unsafe { core::ptr::write_volatile((addr + off + i) as *mut u8, b) };
        }
        off += n;
    }
}

/// Leak a heap allocation filled with the sentinel and return its byte range.
/// Forgetting it is deliberate: wipe destroys the allocator's metadata, and the
/// allocation must not be freed into the fresh heap afterward.
fn plant_heap_sentinel() -> (usize, usize) {
    let mut buf = alloc::vec![0u8; 8192];
    let base = buf.as_mut_ptr() as usize;
    let n = SENTINEL.len();
    let mut off = 0;
    while off + n <= buf.len() {
        for (i, &b) in SENTINEL.iter().enumerate() {
            unsafe { core::ptr::write_volatile((base + off + i) as *mut u8, b) };
        }
        off += n;
    }
    let range = (base, base + buf.len());
    core::mem::forget(buf);
    range
}

/// Plant the raw sentinel at the start, middle and end of the frame pool. Used by
/// the fault-injection test to seed known secret bytes that the fatal-exception
/// handler must scrub before halting.
pub fn plant_fault_sentinel() {
    let (fs, fe) = mem::frame_pool_range();
    plant(fs);
    plant((fs + (fe - fs) / 2) & !0xFFF);
    plant((fe - 4096) & !0xFFF);
}

/// Count sentinel occurrences across the managed session RAM (frame pool and
/// vault). Called from the fatal-exception handler after the scrub to prove no
/// planted secret survived. Non-allocating and touches only mapped regions, so it
/// is safe to run from a fault context.
pub fn fault_sentinel_count() -> u64 {
    let (fs, fe) = mem::frame_pool_range();
    let (vs, ve) = mem::vault_region_range();
    scan(fs, fe, SENTINEL) + scan(vs, ve, SENTINEL)
}

/// Run the full amnesia proof. Returns true on PASS.
pub fn prove() -> bool {
    println!("\n[amnesia] === proving trace-free teardown ===");

    // A live agent session with a real secret in the encrypted vault.
    session::start();
    let secret = b"AURORA_SENTINEL_DO_NOT_PERSIST_7f3a9c:api-key";
    session::vault_put("agent-secret", secret);
    // A REAL read: this decrypts the secret into a stack buffer, the exact path
    // that used to leave plaintext on the kernel stack past a wipe. The fix
    // scrubs that stack scratch immediately, and the wipe scrubs the free stack.
    session::vault_get("agent-secret");

    // Plant the raw sentinel at the start, middle and end of the frame pool so a
    // partial scrub could not pass unnoticed.
    let (fs, fe) = mem::frame_pool_range();
    let mid = fs + (fe - fs) / 2;
    plant(fs);
    plant(mid & !0xFFF);
    plant((fe - 4096) & !0xFFF);

    // Prove no durable write happened: attempt to persist the secret and watch
    // the guard refuse it.
    let _ = persistence::guard_durable_write("agent-secret", secret);

    // A heap-resident copy must also die. Plant a sentinel on the heap BEFORE
    // the ordinary wipe so the normal user-facing path is what gets proved,
    // rather than only the special forced fault-path wiper.
    let (hs, he) = mem::heap_region_range();
    let _ = plant_heap_sentinel();
    let heap_pre = scan(hs, he, SENTINEL);

    // Scan managed session RAM: vault, frame pool and heap.
    let (vs, ve) = mem::vault_region_range();
    let scanned = (ve - vs) + (fe - fs) + (he - hs);
    let pre = scan(vs, ve, SENTINEL) + scan(fs, fe, SENTINEL) + heap_pre;
    println!(
        "[amnesia] pre-wipe scan: sentinel plaintext appears {} times across {} bytes (vault+frames+heap)",
        pre, scanned
    );

    // The kill switch.
    wipe::wipe_and_report();

    // Re-scan every managed byte.
    let post = scan(vs, ve, SENTINEL) + scan(fs, fe, SENTINEL);
    let heap_post_normal = scan(hs, he, SENTINEL);
    println!(
        "[amnesia] post-wipe scan: sentinel plaintext appears {} times across {} bytes (vault+frames)",
        post, (ve - vs) + (fe - fs)
    );
    println!(
        "[amnesia] post-wipe heap scan: sentinel plaintext appears {} times across {} bytes (ordinary wipe path)",
        heap_post_normal, he - hs
    );

    // Also scan the free part of the kernel stack, below the live frames. This
    // is where a decrypted vault secret used to survive a wipe. Leave a guard
    // below SP so we do not read this function's own live frame.
    let (sb, _st) = mem::stack_region_range();
    let se = (sp_now().saturating_sub(1024)) & !0xF;
    let stack_post = if se > sb { scan(sb, se, SENTINEL) } else { 0 };
    println!(
        "[amnesia] post-wipe kernel-stack scan: sentinel plaintext appears {} times across {} bytes",
        stack_post,
        se.saturating_sub(sb)
    );

    // Also prove the lock-free fault wipe arms the same heap guarantee. Plant a
    // fresh sentinel after the heap rebuild and use wipe_forced (which halts in
    // production; the proof rebuilds the heap explicitly afterward).
    let _ = plant_heap_sentinel();
    let heap_pre_forced = scan(hs, he, SENTINEL);
    wipe::wipe_forced();
    let heap_post_forced = scan(hs, he, SENTINEL);
    println!(
        "[amnesia] post-wipe forced heap scan: sentinel plaintext appears {} times across {} bytes (in-use heap)",
        heap_post_forced,
        he - hs
    );
    // Rebuild the heap the forced wipe just scrubbed so the rest of boot can allocate.
    mem::reinit_heap();

    let durable = persistence::durable_writes();
    println!(
        "[persistence] durable writes this session: {} (RAM-only enforced), {} attempt(s) refused",
        durable,
        persistence::refused_attempts()
    );

    let pass = pre > 0
        && post == 0
        && stack_post == 0
        && durable == 0
        && heap_pre > 0
        && heap_post_normal == 0
        && heap_pre_forced > 0
        && heap_post_forced == 0;
    if pass {
        println!("[amnesia] PASS: session RAM, kernel stack, and in-use heap are clean, sentinel fully scrubbed, zero durable writes");
    } else {
        println!(
            "[amnesia] FAIL: pre={} post={} stack_post={} heap_pre={} heap_post_normal={} heap_pre_forced={} heap_post_forced={} durable={}",
            pre, post, stack_post, heap_pre, heap_post_normal, heap_pre_forced, heap_post_forced, durable
        );
    }
    pass
}
