//! Per-task EL0 address spaces.
//!
//! Each space has a private level-1 root copied from the kernel root, a private
//! L2/L3 pair and three physical frames for code, data and stack. The user window
//! lives at a high VA that has no identity mapping in the kernel root. The three
//! page tables are static BSS arrays (zeroed when a space is destroyed); the
//! user pages come from the wipable frame pool. A switch installs the task's
//! TTBR0 and performs a full TLB invalidate.

use core::ptr::addr_of_mut;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::ptable::{self, page_4k, table_desc, user_code_page, ENTRIES, PAGE_SIZE};
use crate::{mem, mmu, zeroize};

const PER_CPU: usize = 4;
pub mod mobile;
const PINNED: usize = PER_CPU * crate::smp::MAX_CPUS;
pub const MAX_ASPACES: usize = PINNED + crate::smp::task_state::MAX;
const _: () = assert!(MAX_ASPACES <= u8::MAX as usize);

fn local(id: usize) -> bool {
    (id < PINNED && id / PER_CPU == crate::smp::cpu_id()) || mobile::local(id)
}
/// 32 GiB: inside the 39-bit TTBR0 range, far from the 0..4 GiB kernel identity map.
pub const USER_VA_BASE: usize = 0x0000_0008_0000_0000;
pub const USER_REGION_SIZE: usize = 4 * PAGE_SIZE;
const CODE_OFF: usize = 0;
const DATA_OFF: usize = PAGE_SIZE;
const STACK_OFF: usize = 3 * PAGE_SIZE;

const EMPTY_SPACE: Space = Space {
    used: false,
    bound: false,
    code: 0,
    data: 0,
    stack: 0,
    root: 0,
    l2: 0,
    l3: 0,
};

#[derive(Clone, Copy)]
struct Space {
    used: bool,
    bound: bool,
    code: usize,
    data: usize,
    stack: usize,
    root: usize,
    l2: usize,
    l3: usize,
}

#[repr(C, align(4096))]
#[derive(Clone, Copy)]
struct Table([u64; ENTRIES]);
const EMPTY_TABLE: Table = Table([0; ENTRIES]);

#[link_section = ".bss.pagetables"]
static mut ROOTS: [Table; MAX_ASPACES] = [EMPTY_TABLE; MAX_ASPACES];
#[link_section = ".bss.pagetables"]
static mut L2S: [Table; MAX_ASPACES] = [EMPTY_TABLE; MAX_ASPACES];
#[link_section = ".bss.pagetables"]
static mut L3S: [Table; MAX_ASPACES] = [EMPTY_TABLE; MAX_ASPACES];

static mut SPACES: [Space; MAX_ASPACES] = [EMPTY_SPACE; MAX_ASPACES];
static ACTIVE: [AtomicUsize; crate::smp::MAX_CPUS] =
    [const { AtomicUsize::new(MAX_ASPACES) }; crate::smp::MAX_CPUS];

fn active() -> &'static AtomicUsize {
    &ACTIVE[crate::smp::cpu_id()]
}

fn table_ptr(base: *mut Table, i: usize) -> *mut u64 {
    unsafe { (base as *mut u64).add(i * ENTRIES) }
}

fn zero_page(pa: usize) {
    unsafe {
        zeroize::bytes(core::slice::from_raw_parts_mut(pa as *mut u8, PAGE_SIZE));
    }
}

fn allocate_frames() -> Option<[usize; 3]> {
    let code = mem::alloc_frame()?;
    let data = match mem::alloc_frame() {
        Some(x) => x,
        None => {
            mem::free_frame(code);
            return None;
        }
    };
    let stack = match mem::alloc_frame() {
        Some(x) => x,
        None => {
            mem::free_frame(code);
            mem::free_frame(data);
            return None;
        }
    };
    Some([code, data, stack])
}

// A peer must never spin for a frame lock held by a faulting wipe initiator.
static PEER_FRAMES: [[AtomicUsize; 3]; PINNED - PER_CPU] =
    [const { [const { AtomicUsize::new(0) }; 3] }; PINNED - PER_CPU];

pub fn reserve_peers(mask: u32) -> bool {
    assert_eq!(crate::smp::cpu_id(), 0);
    // Allow three skipped sentinel pages and one local code/data/stack triple.
    let needed = (mask & !1).count_ones() as usize * PER_CPU * 3;
    if mem::frames_free() < needed + 6 {
        return false;
    }
    let (start, end) = mem::frame_pool_range();
    for (index, slot) in PEER_FRAMES.iter().enumerate() {
        if mask & (1 << (index / PER_CPU + 1)) == 0 {
            continue;
        }
        for addr in slot {
            if addr.load(Ordering::Acquire) != 0 {
                continue;
            }
            let frame = loop {
                let f = mem::alloc_frame().expect("peer frames");
                // Keep the three boot-proof sentinel pages out of live spaces.
                if ![start, (start + end) / 2, end - PAGE_SIZE].contains(&f) {
                    break f;
                }
            };
            addr.store(frame, Ordering::Release);
        }
    }
    true
}

/// Allocate a new page-table root, user table pair and three user frames.
/// Returns a slot id, or None without leaking any partial allocation.
pub fn create() -> Option<usize> {
    crate::exceptions::without_irqs(create_inner)
}

fn create_inner() -> Option<usize> {
    unsafe {
        let spaces = addr_of_mut!(SPACES) as *mut Space;
        let mut slot = None;
        let base = crate::smp::cpu_id() * PER_CPU;
        for i in base..base + PER_CPU {
            if !(*spaces.add(i)).used {
                slot = Some(i);
                break;
            }
        }
        populate(slot?)
    }
}

fn populate(id: usize) -> Option<usize> {
    unsafe {
        let spaces = addr_of_mut!(SPACES) as *mut Space;
        let [code, data, stack] = if !(PER_CPU..PINNED).contains(&id) {
            allocate_frames()?
        } else {
            let frames = PEER_FRAMES[id - PER_CPU]
                .each_ref()
                .map(|p| p.load(Ordering::Acquire));
            if frames.contains(&0) {
                return None;
            }
            frames
        };
        zero_page(code);
        zero_page(data);
        zero_page(stack);

        let root = table_ptr(addr_of_mut!(ROOTS) as *mut Table, id);
        let l2 = table_ptr(addr_of_mut!(L2S) as *mut Table, id);
        let l3 = table_ptr(addr_of_mut!(L3S) as *mut Table, id);
        zeroize::bytes(core::slice::from_raw_parts_mut(root as *mut u8, PAGE_SIZE));
        zeroize::bytes(core::slice::from_raw_parts_mut(l2 as *mut u8, PAGE_SIZE));
        zeroize::bytes(core::slice::from_raw_parts_mut(l3 as *mut u8, PAGE_SIZE));
        mmu::copy_kernel_root(root);
        l2.write(table_desc(l3 as usize));
        l3.add(ptable::l3_index(CODE_OFF))
            .write(user_code_page(code));
        l3.add(ptable::l3_index(DATA_OFF))
            .write(page_4k(data, true, false));
        l3.add(ptable::l3_index(STACK_OFF))
            .write(page_4k(stack, true, false));
        root.add(ptable::l1_index(USER_VA_BASE))
            .write(table_desc(l2 as usize));

        let sp = &mut *spaces.add(id);
        *sp = Space {
            used: true,
            bound: false,
            code,
            data,
            stack,
            root: root as usize,
            l2: l2 as usize,
            l3: l3 as usize,
        };
        Some(id)
    }
}

/// Code used by an active task, at the fixed high user VA.
pub fn code_va() -> usize {
    USER_VA_BASE + CODE_OFF
}

pub fn data_va() -> usize {
    USER_VA_BASE + DATA_OFF
}

pub fn stack_page_va() -> usize {
    USER_VA_BASE + STACK_OFF
}

pub fn stack_top_va() -> usize {
    stack_page_va() + PAGE_SIZE
}

pub fn active_range() -> (usize, usize) {
    if active().load(Ordering::SeqCst) < MAX_ASPACES {
        (USER_VA_BASE, USER_VA_BASE + USER_REGION_SIZE)
    } else {
        (0, 0)
    }
}

fn table_address(desc: u64) -> usize {
    (desc & 0x0000_ffff_ffff_f000) as usize
}

/// Walk the active task's page tables, checking every page touched by
/// `[ptr, ptr+len)` for valid EL0 read permission (and write permission when
/// `write` is true). This is deliberately stricter than the coarse range check:
/// a write to an RX code page passes `uaccess::range_in_region` but fails here.
pub fn access_ok(ptr: usize, len: usize, write: bool) -> bool {
    let id = active().load(Ordering::SeqCst);
    if !local(id) {
        return false;
    }
    let (start, end) = active_range();
    let last = match ptr.checked_add(len) {
        Some(x) => x,
        None => return false,
    };
    if ptr < start || last > end {
        return false;
    }
    if len == 0 {
        return true;
    }
    unsafe {
        let root = (addr_of_mut!(ROOTS) as *mut u64).add(id * ENTRIES);
        let mut page = ptr & !(PAGE_SIZE - 1);
        while page < last {
            let l1 = *root.add(ptable::l1_index(page));
            if l1 & 0b11 != 0b11 {
                return false;
            }
            let l2 = table_address(l1) as *const u64;
            let l2e = *l2.add(ptable::l2_index(page));
            if l2e & 0b11 != 0b11 {
                return false;
            }
            let l3 = table_address(l2e) as *const u64;
            let leaf = *l3.add(ptable::l3_index(page));
            if if write {
                !ptable::leaf_writable_el0(leaf)
            } else {
                !ptable::leaf_readable_el0(leaf)
            } {
                return false;
            }
            page = match page.checked_add(PAGE_SIZE) {
                Some(x) => x,
                None => return false,
            };
        }
    }
    true
}

/// Copy instruction words into the backing code frame (before activation).
pub fn write_code(id: usize, words: &[u32]) -> bool {
    let bytes =
        unsafe { core::slice::from_raw_parts(words.as_ptr() as *const u8, words.len() * 4) };
    write_code_bytes(id, bytes)
}

/// Copy arbitrary flat AArch64 code bytes into the backing code frame.
pub fn write_code_bytes(id: usize, bytes: &[u8]) -> bool {
    if !local(id) {
        return false;
    }
    unsafe {
        let spaces = addr_of_mut!(SPACES) as *const Space;
        let sp = &*spaces.add(id);
        if !sp.used || sp.bound || bytes.len() > PAGE_SIZE {
            return false;
        }
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), sp.code as *mut u8, bytes.len());
        true
    }
}

/// Copy a message into the beginning of the public stack page (leaving SP_EL0 at
/// the page top so a no-push program can still use it).
pub fn write_stack(id: usize, bytes: &[u8]) -> bool {
    if !local(id) {
        return false;
    }
    unsafe {
        let spaces = addr_of_mut!(SPACES) as *const Space;
        let sp = &*spaces.add(id);
        if !sp.used || sp.bound || bytes.len() > PAGE_SIZE {
            return false;
        }
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), sp.stack as *mut u8, bytes.len());
        true
    }
}

/// Copy bytes to the task data page.
pub fn write_data(id: usize, bytes: &[u8]) -> bool {
    if !local(id) {
        return false;
    }
    unsafe {
        let spaces = addr_of_mut!(SPACES) as *const Space;
        let sp = &*spaces.add(id);
        if !sp.used || sp.bound || bytes.len() > PAGE_SIZE {
            return false;
        }
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), sp.data as *mut u8, bytes.len());
        true
    }
}

// Only the owning scheduler can move a staged space into a TCB.
pub fn bind(id: usize) -> bool {
    if !local(id) || active().load(Ordering::Acquire) == id {
        return false;
    }
    let sp = unsafe { &mut *(addr_of_mut!(SPACES) as *mut Space).add(id) };
    if !sp.used || sp.bound {
        return false;
    }
    sp.bound = true;
    true
}

/// Install a space's root in TTBR0 and mark it as the current user range.
pub fn activate(id: usize) -> bool {
    if !local(id) {
        return false;
    }
    unsafe {
        let spaces = addr_of_mut!(SPACES) as *const Space;
        let sp = &*spaces.add(id);
        if !sp.used {
            return false;
        }
        active().store(id, Ordering::SeqCst);
        mmu::switch_ttbr0(sp.root, (id + 1) as u8);
        true
    }
}

/// Install the kernel root and clear the current user range.
pub fn deactivate() {
    active().store(MAX_ASPACES, Ordering::SeqCst);
    mmu::switch_kernel_root();
}

/// Flush instruction and data caches for the code page after it was written via
/// its kernel physical alias.
pub fn sync_code_icache() {
    mmu::flush_icache_va(USER_VA_BASE + CODE_OFF, PAGE_SIZE);
}

/// Release a space and its frames. Must not be the active space.
pub fn destroy(id: usize) -> bool {
    crate::exceptions::without_irqs(|| destroy_inner(id, false))
}

pub fn reclaim(id: usize) -> bool {
    destroy_inner(id, true)
}

fn destroy_inner(id: usize, bound: bool) -> bool {
    if !local(id) {
        return false;
    }
    if active().load(Ordering::SeqCst) == id {
        return false;
    }
    unsafe {
        let spaces = addr_of_mut!(SPACES) as *mut Space;
        let sp = &mut *spaces.add(id);
        if !sp.used || sp.bound != bound {
            return false;
        }
        zeroize::bytes(core::slice::from_raw_parts_mut(
            sp.root as *mut u8,
            PAGE_SIZE,
        ));
        zeroize::bytes(core::slice::from_raw_parts_mut(sp.l2 as *mut u8, PAGE_SIZE));
        zeroize::bytes(core::slice::from_raw_parts_mut(sp.l3 as *mut u8, PAGE_SIZE));
        zero_page(sp.code);
        zero_page(sp.data);
        zero_page(sp.stack);
        if !(PER_CPU..PINNED).contains(&id) {
            mem::free_frame(sp.code);
            mem::free_frame(sp.data);
            mem::free_frame(sp.stack);
        }
        *sp = EMPTY_SPACE;
        true
    }
}

static CLEARED: AtomicUsize = AtomicUsize::new(0);

static BOUND_AT_STOP: AtomicUsize = AtomicUsize::new(0);

pub fn peer_wipe_evidence() -> (usize, usize) {
    (
        CLEARED.load(Ordering::Acquire),
        BOUND_AT_STOP.load(Ordering::Acquire),
    )
}

/// Forget every per-task address space after the normal wipe has deactivated
/// user mappings and scrubbed the frame pool. Zero the page-table arrays too:
/// they live in BSS, outside the ordinary range scrubs, and must not retain
/// stale user mappings or code-adjacent metadata across a session boundary.
pub fn reset_after_wipe() {
    assert_eq!(crate::smp::cpu_id(), 0);
    crate::exceptions::without_irqs(|| unsafe {
        let spaces = addr_of_mut!(SPACES) as *mut Space;
        let mut checked = 0;
        let mut bound = 0;
        for (index, slot) in PEER_FRAMES.iter().enumerate() {
            for addr in slot {
                let page = addr.swap(0, Ordering::AcqRel);
                if page != 0 {
                    for offset in (0..PAGE_SIZE).step_by(8) {
                        assert_eq!(core::ptr::read_volatile((page + offset) as *const u64), 0);
                    }
                    checked += 1;
                }
            }
            if (*spaces.add(index + PER_CPU)).bound {
                bound |= 1 << (index / PER_CPU + 1);
            }
        }
        BOUND_AT_STOP.store(bound, Ordering::Release);
        CLEARED.store(checked, Ordering::Release);
        forget_roots();
    });
}

// The forced path may have interrupted an allocator or scheduler lock.
pub fn forget_roots() {
    mobile::reset();
    for slot in &ACTIVE {
        slot.store(MAX_ASPACES, Ordering::Release);
    }
    unsafe {
        let spaces = addr_of_mut!(SPACES) as *mut Space;
        for i in 0..MAX_ASPACES {
            *spaces.add(i) = EMPTY_SPACE;
        }
        for table in [
            addr_of_mut!(ROOTS) as *mut u8,
            addr_of_mut!(L2S) as *mut u8,
            addr_of_mut!(L3S) as *mut u8,
        ] {
            zeroize::bytes(core::slice::from_raw_parts_mut(
                table,
                MAX_ASPACES * PAGE_SIZE,
            ));
        }
    }
}
