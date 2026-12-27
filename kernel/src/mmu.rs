//! Kernel virtual memory and the low-level hooks for per-task user roots.
//!
//! The kernel root maps the first 4 GiB as 1 GiB blocks and splits only the 2 MiB
//! region containing the stack guard page. There are no EL0-accessible entries in
//! this root. User address spaces copy this root and add a private high-VA mapping
//! (see `aspace.rs`), so one task cannot reach another task's code or data.

use core::ptr::{addr_of, addr_of_mut};

use crate::ptable::{
    self, block_1g, block_2m_nx, kernel_rodata_page, kernel_text_page, page_4k, table_desc,
    BLOCK_1G, BLOCK_2M, ENTRIES, PAGE_SIZE,
};

#[repr(C, align(4096))]
#[derive(Clone, Copy)]
struct PageTable([u64; ENTRIES]);

/// Level-3 tables covering every 2 MiB block of `.text` and `.rodata`.
/// The linker asserts the kernel image remains within these 16 MiB.
const IMAGE_TABLES: usize = 8;

#[link_section = ".bss.pagetables"]
#[export_name = "aurora_kernel_root"]
static mut L1: PageTable = PageTable([0; ENTRIES]);

/// Level-2 table for the 1 GiB block containing the guard page.
#[link_section = ".bss.pagetables"]
static mut L2_KERNEL: PageTable = PageTable([0; ENTRIES]);

/// raspi4 only: split 0xC000_0000..0xFFFF_FFFF so the 960 MiB of RAM below
/// 0xFC00_0000 is Normal memory and just the top 64 MiB is Device MMIO.
#[cfg(feature = "raspi4")]
#[link_section = ".bss.pagetables"]
static mut L2_BOARD: PageTable = PageTable([0; ENTRIES]);

/// Level-3 table that leaves just the stack guard page unmapped.
#[link_section = ".bss.pagetables"]
static mut L3_GUARD: PageTable = PageTable([0; ENTRIES]);

/// Level-3 table for the dedicated shell wipe stack's 2 MiB block.
#[link_section = ".bss.pagetables"]
static mut L3_WIPE_GUARD: PageTable = PageTable([0; ENTRIES]);

/// Level-3 tables for the `.text` + `.rodata` blocks: text is RO+X, rodata is
/// RO+NX, and the rest of each block is RW+NX. Combined with SCTLR_EL1.WXN this
/// is the kernel W^X + read-only-data split.
#[link_section = ".bss.pagetables"]
static mut L3_IMAGE: [PageTable; IMAGE_TABLES] = [PageTable([0; ENTRIES]); IMAGE_TABLES];

extern "C" {
    static __guard_start: u8;
    static __text_start: u8;
    static __text_end: u8;
    static __rodata_start: u8;
    static __rodata_end: u8;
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
pub fn switch_ttbr0(root: usize, asid: u8) {
    unsafe {
        core::arch::asm!(
            "dsb ish",
            "msr ttbr0_el1, {r}",
            "isb",
            "tlbi vmalle1",
            "dsb ish",
            "isb",
            r = in(reg) root as u64 | ((asid as u64) << 48),
            options(nostack),
        );
    }
}

/// Return to the kernel root (no EL0 mappings).
pub fn switch_kernel_root() {
    switch_ttbr0(kernel_root_pa(), 0);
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

        // Block 0: device MMIO on virt; normal RAM on BCM2711 (kernel loads at 0x80000).
        #[cfg(feature = "raspi4")]
        let block0_device = false;
        #[cfg(not(feature = "raspi4"))]
        let block0_device = true;
        *l1.add(0) = block_1g(0x0000_0000, block0_device);
        // Blocks 1..4: normal cacheable RAM. No EL0 mapping exists in this root.
        *l1.add(1) = block_1g(0x4000_0000, false);
        *l1.add(2) = block_1g(0x8000_0000, false);
        // On BCM2711 the top 1 GiB block is mostly RAM: Linux reports System
        // RAM through 0xFBFF_FFFF. Only the top 64 MiB (0xFC00_0000..top) is
        // Device MMIO. Do not map the whole block Device (the pre-fix bug).
        #[cfg(feature = "raspi4")]
        {
            let board = addr_of_mut!(L2_BOARD) as *mut u64;
            const RAM_END: usize = 0xFC00_0000;
            for i in 0..ENTRIES {
                let pa = 0xC000_0000 + i * BLOCK_2M;
                *board.add(i) = if pa < RAM_END {
                    block_2m_nx(pa)
                } else {
                    ptable::block_2m_device(pa)
                };
            }
            *l1.add(3) = table_desc(board as usize);
        }
        #[cfg(not(feature = "raspi4"))]
        {
            // QEMU virt has RAM here; keep the original identity block.
            *l1.add(3) = block_1g(0xC000_0000, false);
        }

        refine_kernel_block(l1);
        refine_guard_mapping();
        refine_wipe_guard_mapping();

        enable_translation(l1 as u64);
    }
}

/// Enable the same kernel translation tree on another CPU.  The page tables
/// and MAIR/TCR values are immutable after mmu::init(), so this only installs
/// per-CPU registers.
pub fn enable_secondary() {
    unsafe { enable_translation(core::ptr::addr_of!(L1) as u64) };
}

unsafe fn enable_translation(root: u64) {
    core::arch::asm!(
        "msr mair_el1, {mair}",
        "msr tcr_el1,  {tcr}",
        "msr ttbr0_el1, {ttbr}",
        "isb",
        mair = in(reg) ptable::mair_value(),
        tcr  = in(reg) ptable::tcr_value(),
        ttbr = in(reg) root,
    );

    core::arch::asm!("tlbi vmalle1", "dsb ish", "isb");

    // Enable MMU (M), data cache (C), instruction cache (I).
    let mut sctlr: u64;
    core::arch::asm!("mrs {}, sctlr_el1", out(reg) sctlr);
    // M, C, I, and WXN: writable mappings can never be executable.
    sctlr |= (1 << 0) | (1 << 2) | (1 << 12) | (1 << 19);
    core::arch::asm!("msr sctlr_el1, {}", "isb", in(reg) sctlr);
}

pub fn invalidate_local_icache() {
    unsafe { core::arch::asm!("ic iallu", "dsb ish", "isb", options(nostack)) };
}

/// Invalidate the calling CPU's EL1 translation cache.  Used by the SGI TLB
/// shootdown handler after another CPU rewrites a shared mapping.
pub fn invalidate_local_tlb() {
    unsafe { core::arch::asm!("dsb ish", "tlbi vmalle1", "dsb ish", "isb", options(nostack)) };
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
    refine_image_mapping(l1i);
}

/// Split every 2 MiB kernel image block down to 4 KiB pages, then mark the
/// text RO+X, rodata RO+NX and all other kernel RAM RW+NX. The linker asserts
/// that `.text` + `.rodata` fit in `IMAGE_TABLES` blocks; a violation is a link
/// error rather than a boot-time mapping alias.
unsafe fn refine_image_mapping(l1i: usize) {
    let l2 = addr_of_mut!(L2_KERNEL) as *mut u64;
    let text_start = addr_of!(__text_start) as usize;
    let text_end = addr_of!(__text_end) as usize;
    let rodata_start = addr_of!(__rodata_start) as usize;
    let rodata_end = addr_of!(__rodata_end) as usize;

    // The linker layout puts .text immediately before .rodata and both in the
    // kernel's 1 GiB block. Split the whole span at 2 MiB boundaries so wide
    // text cannot alias a different L3 table through `% ENTRIES`.
    let mut block_base = text_start & !(BLOCK_2M - 1);
    let mut table_idx = 0usize;
    while block_base < rodata_end {
        assert!(ptable::l1_index(block_base) == l1i, "kernel image crosses 1 GiB block");
        assert!(table_idx < IMAGE_TABLES, "kernel image exceeds W^X L3 tables");
        let l3 = addr_of_mut!(L3_IMAGE[table_idx]) as *mut u64;
        for i in 0..ENTRIES {
            let va = block_base + i * PAGE_SIZE;
            let d = if va >= text_start && va < text_end {
                kernel_text_page(va)
            } else if va >= rodata_start && va < rodata_end {
                kernel_rodata_page(va)
            } else {
                page_4k(va, false, false)
            };
            *l3.add(i) = d;
        }
        *l2.add(ptable::l2_index(block_base)) = table_desc(l3 as usize);
        table_idx += 1;
        block_base += BLOCK_2M;
    }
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

/// Split the 2 MiB block containing the dedicated wipe stack and leave its
/// guard page invalid. Other pages in the block stay RW+NX.
unsafe fn refine_wipe_guard_mapping() {
    let guard = crate::wipe::shell_wipe_guard_page();
    let l2 = addr_of!(L2_KERNEL) as *mut u64;
    let l3 = addr_of!(L3_WIPE_GUARD) as *mut u64;
    let region_base = guard & !(BLOCK_2M - 1);
    assert!(
        region_base != (guard_page_addr() & !(BLOCK_2M - 1)),
        "dedicated wipe guard shares the main guard block"
    );
    for i in 0..ENTRIES {
        *l3.add(i) = page_4k(region_base + i * PAGE_SIZE, false, false);
    }
    *l3.add(ptable::l3_index(guard)) = 0;
    *l2.add(ptable::l2_index(guard)) = table_desc(l3 as usize);
}

/// True when the current EL1 translation regime maps `va`.
pub fn is_mapped(va: usize) -> bool {
    let par: u64;
    unsafe {
        core::arch::asm!("at s1e1r, {}", in(reg) va);
        core::arch::asm!("dsb ish", "isb");
        core::arch::asm!("mrs {}, par_el1", out(reg) par);
    }
    par & 1 == 0
}

/// True once translation is on; read back SCTLR_EL1.M.
pub fn is_enabled() -> bool {
    let sctlr: u64;
    unsafe { core::arch::asm!("mrs {}, sctlr_el1", out(reg) sctlr) };
    sctlr & 1 != 0
}
