//! Kernel virtual memory and the low-level hooks for per-task user roots.
//!
//! The kernel root maps the first 4 GiB as 1 GiB blocks and splits only the 2 MiB
//! region containing the stack guard page. There are no EL0-accessible entries in
//! this root. User address spaces copy this root and add a private high-VA mapping
//! (see `aspace.rs`), so one task cannot reach another task's code or data.

use core::ptr::addr_of;

use crate::ptable::{
    self, block_1g, block_2m_nx, kernel_text_page, page_4k, table_desc, BLOCK_1G, BLOCK_2M,
    ENTRIES, PAGE_SIZE,
};

#[repr(C, align(4096))]
struct PageTable([u64; ENTRIES]);

#[link_section = ".bss.pagetables"]
static mut L1: PageTable = PageTable([0; ENTRIES]);

/// Level-2 table for the 1 GiB block containing the guard page.
#[link_section = ".bss.pagetables"]
static mut L2_KERNEL: PageTable = PageTable([0; ENTRIES]);

/// Level-3 table that leaves just the stack guard page unmapped.
#[link_section = ".bss.pagetables"]
static mut L3_GUARD: PageTable = PageTable([0; ENTRIES]);

/// Level-3 table for the 2 MiB kernel image block: text is RO+X, the rest of
/// the block is RW+NX. Combined with SCTLR_EL1.WXN this is the kernel W^X split.
#[link_section = ".bss.pagetables"]
static mut L3_TEXT: PageTable = PageTable([0; ENTRIES]);

extern "C" {
    static __guard_start: u8;
    static __text_start: u8;
    static __text_end: u8;
}

fn guard_page_addr() -> usize {
    addr_of!(__guard_start) as usize
}

/// Physical address of the kernel's level-1 translation root.
pub fn kernel_root_pa() -> usize {
    addr_of!(L1) as usize
}

/// Copy the kernel root entries into a caller-provided root. Caller must
/// subsequently add its own private user-window entries and synchronise.
pub unsafe fn copy_kernel_root(dst: *mut u64) {
    core::ptr::copy_nonoverlapping(addr_of!(L1) as *const u64, dst, ENTRIES);
}

/// Install `root` in TTBR0_EL1 and invalidate the EL1 TLB. Caller must have
/// masked interrupts and must not free the old root before this completes.
pub fn switch_ttbr0(root: usize) {
    unsafe {
        core::arch::asm!(
            "dsb ish",
            "msr ttbr0_el1, {r}",
            "isb",
            "tlbi vmalle1",
            "dsb ish",
            "isb",
            r = in(reg) root as u64,
            options(nostack),
        );
    }
}

/// Return to the kernel root (no EL0 mappings).
pub fn switch_kernel_root() {
    switch_ttbr0(kernel_root_pa());
}

/// Clean the D-cache to the point of unification and invalidate the instruction
/// cache for a freshly loaded user code range at its user VA.
pub fn flush_icache_va(start: usize, len: usize) {
    let end = start + len;
    let mut p = start & !63;
    while p < end {
        unsafe { core::arch::asm!("dc cvau, {a}", a = in(reg) p, options(nostack)) };
        p += 64;
    }
    unsafe { core::arch::asm!("dsb ish", options(nostack)) };
    let mut p = start & !63;
    while p < end {
        unsafe { core::arch::asm!("ic ivau, {a}", a = in(reg) p, options(nostack)) };
        p += 64;
    }
    unsafe { core::arch::asm!("dsb ish", "isb", options(nostack)) };
}

/// Invalidate the whole instruction cache after a wipe scrubbed per-task stacks,
/// page tables and other static buffers that may have held executable data.
pub fn invalidate_icache_all() {
    unsafe {
        core::arch::asm!("ic ialluis", "dsb ish", "isb", options(nostack, preserves_flags));
    }
}

pub fn init() {
    unsafe {
        let l1 = addr_of!(L1) as *mut u64;

        // Block 0 (0x0000_0000..0x4000_0000): device MMIO (UART, GIC, ...).
        *l1.add(0) = block_1g(0x0000_0000, true);
        // Blocks 1..4: normal cacheable RAM. No EL0 mapping exists in this root.
        *l1.add(1) = block_1g(0x4000_0000, false);
        *l1.add(2) = block_1g(0x8000_0000, false);
        *l1.add(3) = block_1g(0xC000_0000, false);

        refine_kernel_block(l1);
        refine_guard_mapping();

        core::arch::asm!(
            "msr mair_el1, {mair}",
            "msr tcr_el1,  {tcr}",
            "msr ttbr0_el1, {ttbr}",
            "isb",
            mair = in(reg) ptable::mair_value(),
            tcr  = in(reg) ptable::tcr_value(),
            ttbr = in(reg) l1 as u64,
        );

        core::arch::asm!("tlbi vmalle1", "dsb ish", "isb");

        // Enable MMU (M), data cache (C), instruction cache (I).
        let mut sctlr: u64;
        core::arch::asm!("mrs {}, sctlr_el1", out(reg) sctlr);
        // M, C, I, and WXN: writable mappings can never be executable.
        sctlr |= (1 << 0) | (1 << 2) | (1 << 12) | (1 << 19);
        core::arch::asm!("msr sctlr_el1, {}", "isb", in(reg) sctlr);
    }
}

/// Split the 1 GiB block holding the guard page into 2 MiB EL1-only blocks.
unsafe fn refine_kernel_block(l1: *mut u64) {
    let guard = guard_page_addr();
    let l1i = ptable::l1_index(guard);
    let l2 = addr_of!(L2_KERNEL) as *mut u64;
    let block_base = l1i * BLOCK_1G;
    for i in 0..ENTRIES {
        *l2.add(i) = block_2m_nx(block_base + i * BLOCK_2M);
    }
    *l1.add(l1i) = table_desc(l2 as usize);
    refine_text_mapping(l1i);
}

/// Split the 2 MiB kernel image block down to 4 KiB pages, then mark only the
/// linker `.text` pages read-only + executable. All other kernel RAM is RW+NX.
unsafe fn refine_text_mapping(l1i: usize) {
    let l2 = addr_of!(L2_KERNEL) as *mut u64;
    let l3 = addr_of!(L3_TEXT) as *mut u64;
    let l1i_current = l1i;
    let text_start = addr_of!(__text_start) as usize;
    let text_end = addr_of!(__text_end) as usize;
    let l2i = ptable::l2_index(text_start);
    let block_base = l1i_current * BLOCK_1G + l2i * BLOCK_2M;
    for i in 0..ENTRIES {
        let va = block_base + i * PAGE_SIZE;
        *l3.add(i) = if va >= text_start && va < text_end {
            kernel_text_page(va)
        } else {
            page_4k(va, false, false)
        };
    }
    let map_end = (text_end + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    let mut p = text_start & !(PAGE_SIZE - 1);
    while p < map_end {
        let page = p / PAGE_SIZE % ENTRIES;
        *l3.add(page) = kernel_text_page(p);
        p += PAGE_SIZE;
    }
    *l2.add(l2i) = table_desc(l3 as usize);
}

/// Split only the 2 MiB guard region to 4 KiB pages and leave the guard page
/// invalid. All other entries stay EL1-only and identity mapped.
unsafe fn refine_guard_mapping() {
    let guard = guard_page_addr();
    let l2 = addr_of!(L2_KERNEL) as *mut u64;
    let l3 = addr_of!(L3_GUARD) as *mut u64;
    let region_base = guard & !(BLOCK_2M - 1);
    for i in 0..ENTRIES {
        *l3.add(i) = page_4k(region_base + i * PAGE_SIZE, false, false);
    }
    *l3.add(ptable::l3_index(guard)) = 0;
    *l2.add(ptable::l2_index(guard)) = table_desc(l3 as usize);
}

/// True once translation is on; read back SCTLR_EL1.M.
pub fn is_enabled() -> bool {
    let sctlr: u64;
    unsafe { core::arch::asm!("mrs {}, sctlr_el1", out(reg) sctlr) };
    sctlr & 1 != 0
}
