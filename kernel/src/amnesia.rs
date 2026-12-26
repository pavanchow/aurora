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
    pub wipe_stack: u64,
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
            + self.wipe_stack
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
    let sp = sp_now();
    let (sb, st) = mem::stack_region_range();
    let (es, ee) = mem::estack_region_range();
    let (ws, wt) = wipe::shell_wipe_stack_range();
    let (ts, te) = crate::sched::task_stack_region();
    let (ss, se) = crate::smp::stack_region();
    let active_end = |start: usize, end: usize| {
        if sp > start && sp <= end {
            (sp.saturating_sub(256) & !0xF).min(end)
        } else {
            end
        }
    };
    let stack = scan(sb, active_end(sb, st), needle);
    let wipe_stack = scan(ws, active_end(ws, wt), needle);
    Residue {
        vault: scan(vs, ve, needle),
        frames: scan(fs, fe, needle),
        netbuf: scan(ns, ne, needle),
        heap: scan(hs, he, needle),
        stack,
        wipe_stack,
        estack: scan(es, active_end(es, ee), needle),
        task_stacks: scan(ts, te, needle) + scan(ss, se, needle),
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

/// Stress the data cache with a 3 MiB buffer (larger than the Pi 4's 1 MiB L2),
/// then wipe and rescan through an explicitly discarded cache. The explicit
/// discard without clean makes the post-wipe scan read what is in RAM rather
/// than the cached zero line, so a missing writeback cannot hide a residual.
fn cache_pressure_probe() -> bool {
    const PRESSURE_BYTES: usize = 3 * 1024 * 1024;
    println!("\n[amnesia] === cache-pressure wipe probe ===");
    let mut pressure = alloc::vec![0x5Au8; PRESSURE_BYTES];
    let pbase = pressure.as_mut_ptr() as usize;

    let (fs, fe) = mem::frame_pool_range();
    let (hs, he) = mem::heap_region_range();
    let (vs, ve) = mem::vault_region_range();
    plant(fs);
    plant((fs + (fe - fs) / 2) & !0xFFF);
    plant((fe - 4096) & !0xFFF);
    let _ = plant_heap_sentinel();
    let pre = scan(fs, fe, SENTINEL) + scan(hs, he, SENTINEL) + scan(vs, ve, SENTINEL);
    println!(
        "[amnesia] cache-pressure pre-scan: sentinel plaintext appears {} times across {} bytes",
        pre,
        (fe - fs) + (he - hs) + (ve - vs)
    );

    // Dirty and reload the whole buffer twice. This is deliberately after the
    // sentinel scan, so sentinel cache lines started warm and are forced out.
    for _ in 0..2 {
        let mut i = 0usize;
        while i < PRESSURE_BYTES {
            let p = (pbase + i) as *mut u8;
            let v = unsafe { core::ptr::read_volatile(p) };
            unsafe { core::ptr::write_volatile(p, v.wrapping_add(1)) };
            i += 1;
        }
    }
    unsafe { core::arch::asm!("dsb sy", options(nostack)) };
    core::mem::forget(pressure);

    wipe::wipe_and_report();

    // Invalidate the zeroed lines without writing them back. A missed writeback
    // would now reveal the old physical bytes, not a cached zero.
    wipe::discard_dcache_for_proof(vs, ve);
    wipe::discard_dcache_for_proof(fs, fe);
    wipe::discard_dcache_for_proof(hs, he);
    let post = scan(vs, ve, SENTINEL) + scan(fs, fe, SENTINEL) + scan(hs, he, SENTINEL);
    println!(
        "[amnesia] cache-pressure post-scan: sentinel plaintext appears {} times across {} bytes (after cleanless discard)",
        post,
        (ve - vs) + (fe - fs) + (he - hs)
    );
    let pass = pre > 0 && post == 0;
    if pass {
        println!("[amnesia] cache-pressure PASS: 3 MiB thrash, wipe, cleanless cache discard, sentinel absent");
    } else {
        println!("[amnesia] cache-pressure FAIL: pre={} post={}", pre, post);
    }
    pass
}

/// Run the full amnesia proof. Returns true on PASS.
pub fn prove() -> bool {
    println!("\n[amnesia] === proving trace-free teardown ===");

    // A live agent session with a real secret in the encrypted vault.
    session::start();
    crate::smp::user_probe::prove();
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

    let (pages, bound) = crate::aspace::peer_wipe_evidence();
    if pages > 0 {
        assert_eq!(bound as u32, crate::smp::parked_mask());
        assert!(!crate::smp::users::active() && !session::time_granted());
        println!("[smp-el0] peer pages checked zero={} cohort closed", pages);
    }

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

    let cache_pressure_ok = cache_pressure_probe();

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
        && heap_post_forced == 0
        && cache_pressure_ok;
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
