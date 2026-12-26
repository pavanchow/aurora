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

pub const MAX_ASPACES: usize = 4;
/// 32 GiB: inside the 39-bit TTBR0 range, far from the 0..4 GiB kernel identity map.
pub const USER_VA_BASE: usize = 0x0000_0008_0000_0000;
pub const USER_REGION_SIZE: usize = 4 * PAGE_SIZE;
const CODE_OFF: usize = 0;
const DATA_OFF: usize = PAGE_SIZE;
const STACK_OFF: usize = 3 * PAGE_SIZE;

const EMPTY_SPACE: Space = Space {
    used: false,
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

/// Allocate a new page-table root, user table pair and three user frames.
/// Returns a slot id, or None without leaking any partial allocation.
pub fn create() -> Option<usize> {
    assert_eq!(crate::smp::cpu_id(), 0);
    crate::exceptions::without_irqs(create_inner)
}

fn create_inner() -> Option<usize> {
    unsafe {
        let spaces = addr_of_mut!(SPACES) as *mut Space;
        let mut slot = None;
        for i in 0..MAX_ASPACES {
            if !(*spaces.add(i)).used {
                slot = Some(i);
                break;
            }
        }
        let id = slot?;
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
    if id >= MAX_ASPACES {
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
    assert_eq!(crate::smp::cpu_id(), 0);
    if id >= MAX_ASPACES {
        return false;
    }
    unsafe {
        let spaces = addr_of_mut!(SPACES) as *const Space;
        let sp = &*spaces.add(id);
        if !sp.used || bytes.len() > PAGE_SIZE {
            return false;
        }
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), sp.code as *mut u8, bytes.len());
        true
    }
}

/// Copy a message into the beginning of the public stack page (leaving SP_EL0 at
/// the page top so a no-push program can still use it).
pub fn write_stack(id: usize, bytes: &[u8]) -> bool {
    assert_eq!(crate::smp::cpu_id(), 0);
    if id >= MAX_ASPACES {
        return false;
    }
    unsafe {
        let spaces = addr_of_mut!(SPACES) as *const Space;
        let sp = &*spaces.add(id);
        if !sp.used || bytes.len() > PAGE_SIZE {
            return false;
        }
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), sp.stack as *mut u8, bytes.len());
        true
    }
}

/// Copy bytes to the task data page.
pub fn write_data(id: usize, bytes: &[u8]) -> bool {
    assert_eq!(crate::smp::cpu_id(), 0);
    if id >= MAX_ASPACES {
        return false;
    }
    unsafe {
        let spaces = addr_of_mut!(SPACES) as *const Space;
        let sp = &*spaces.add(id);
        if !sp.used || bytes.len() > PAGE_SIZE {
            return false;
        }
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), sp.data as *mut u8, bytes.len());
        true
    }
}

/// Install a space's root in TTBR0 and mark it as the current user range.
pub fn activate(id: usize) -> bool {
    assert_eq!(crate::smp::cpu_id(), 0);
    if id >= MAX_ASPACES {
        return false;
    }
    unsafe {
        let spaces = addr_of_mut!(SPACES) as *const Space;
        let sp = &*spaces.add(id);
        if !sp.used {
            return false;
        }
        active().store(id, Ordering::SeqCst);
        mmu::switch_ttbr0(sp.root);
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
    assert_eq!(crate::smp::cpu_id(), 0);
    mmu::flush_icache_va(USER_VA_BASE + CODE_OFF, PAGE_SIZE);
}

/// Release a space and its frames. Must not be the active space.
pub fn destroy(id: usize) -> bool {
    assert_eq!(crate::smp::cpu_id(), 0);
    crate::exceptions::without_irqs(|| destroy_inner(id))
}

fn destroy_inner(id: usize) -> bool {
    if id >= MAX_ASPACES {
        return false;
    }
    if active().load(Ordering::SeqCst) == id {
        return false;
    }
    unsafe {
        let spaces = addr_of_mut!(SPACES) as *mut Space;
        let sp = &mut *spaces.add(id);
        if !sp.used {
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
        mem::free_frame(sp.code);
        mem::free_frame(sp.data);
        mem::free_frame(sp.stack);
        *sp = EMPTY_SPACE;
        true
    }
}

/// Forget every per-task address space after the normal wipe has deactivated
/// user mappings and scrubbed the frame pool. Zero the page-table arrays too:
/// they live in BSS, outside the ordinary range scrubs, and must not retain
/// stale user mappings or code-adjacent metadata across a session boundary.
pub fn reset_after_wipe() {
    assert_eq!(crate::smp::cpu_id(), 0);
    crate::exceptions::without_irqs(|| unsafe {
        active().store(MAX_ASPACES, Ordering::SeqCst);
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
    });
}
