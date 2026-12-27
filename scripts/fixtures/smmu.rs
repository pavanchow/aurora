//! Standalone QEMU virt fixture. No session, keys, NIC, guest OS or allocator.
#![no_std]
#![no_main]

use core::arch::{asm, global_asm};

global_asm!(
    ".global _start",
    "_start:",
    "msr daifset, #15",
    "mov x0, #0x40800000",
    "mov sp, x0",
    "bl exercise",
    "b .",
);

const UART: usize = 0x0900_0000;
const SMMU: usize = 0x0905_0000;
const CFG: usize = 0x3f00_8000;
const BAR: usize = 0x1000_0000;
const PAGE: usize = 4096;
const STREAMS: usize = 0x4100_0000;
const COMMANDS: usize = STREAMS + PAGE;
const EVENTS: usize = COMMANDS + PAGE;
const L1: usize = EVENTS + PAGE;
const L2: usize = L1 + PAGE;
const L3: usize = L2 + PAGE;
const TX: usize = L3 + PAGE;
const RX: usize = TX + PAGE;
const DEVICE_TX: usize = RX + PAGE;
const DEVICE_RX: usize = DEVICE_TX + PAGE;
const GUARD: usize = DEVICE_RX + PAGE;
const SID: usize = 8;

fn load(p: usize) -> u32 {
    unsafe { (p as *const u32).read_volatile() }
}

fn store(p: usize, v: u32) {
    unsafe { (p as *mut u32).write_volatile(v) }
}

fn set64(p: usize, v: u64) {
    unsafe { (p as *mut u64).write_volatile(v) }
}

fn drain() {
    unsafe { asm!("dsb sy", options(nostack, preserves_flags)) }
}

fn finish(code: u8) -> ! {
    store(UART, code.into());
    unsafe { asm!("hvc #0", in("x0") 0x8400_0008_u64, options(noreturn, nostack)) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    finish(b'!')
}

fn checkpoint(code: u8) {
    drain();
    store(UART, code.into());
    while load(UART + 0x18) & 0x10 != 0 {
        core::hint::spin_loop();
    }
    assert_eq!(load(UART), b'.' as u32);
}

fn page(base: usize, word: u32) {
    for offset in (0..PAGE).step_by(4) {
        store(base + offset, word);
    }
}

fn leaf(io: usize) -> usize {
    L3 + ((io >> 12) & 511) * 8
}

fn initialise() {
    assert_eq!(load(CFG), 0x11e8_1234);
    assert_eq!(load(CFG + 4) & 7, 0);
    if load(SMMU) & 3 != 1 {
        checkpoint(b'X');
        finish(b'.');
    }
    assert_eq!(load(SMMU + 0x24), 0);
    for p in (STREAMS..TX).step_by(PAGE) {
        page(p, 0);
    }
    let ste = STREAMS + 64 * SID;
    set64(ste, 1 | (6 << 1));
    // VMID 1, 32-bit IPA, 4 KiB granule, L1 start, AArch64, record faults.
    let vtcr = 32 | (1 << 6) | (1 << 8) | (1 << 10) | (3 << 12);
    set64(ste + 16, 1 | (vtcr << 32) | (1 << 51) | (1 << 58));
    set64(ste + 24, L1 as u64);
    set64(L1 + ((DEVICE_TX >> 30) & 511) * 8, (L2 | 3) as u64);
    set64(L2 + ((DEVICE_TX >> 21) & 511) * 8, (L3 | 3) as u64);
    let page_attrs = (1 << 54) | (1 << 10) | (3 << 8) | (15 << 2) | 3;
    set64(leaf(DEVICE_TX), TX as u64 | page_attrs | (1 << 6));
    set64(leaf(DEVICE_RX), RX as u64 | page_attrs | (2 << 6));

    for offset in (0..PAGE).step_by(4) {
        store(TX + offset, 0xa512_34ef ^ offset as u32);
    }
    page(RX, 0);
    for guard in [DEVICE_TX, DEVICE_RX, GUARD] {
        page(guard, 0x6c5a_9de7);
    }
    drain();
    set64(SMMU + 0x80, STREAMS as u64);
    store(SMMU + 0x88, 4);
    set64(SMMU + 0x90, COMMANDS as u64 | 4);
    set64(SMMU + 0xa0, EVENTS as u64 | 4);
    store(SMMU + 0x20, 0xd);
    while load(SMMU + 0x24) != 0xd {
        core::hint::spin_loop();
    }
    store(CFG + 0x10, BAR as u32);
    store(CFG + 4, 2);
    assert_eq!(load(BAR) & 0xffff, 0xed);
    master(true);
}

fn master(enable: bool) {
    assert_eq!(load(BAR + 0x98) & 1, 0);
    let command = if enable { 6 } else { 2 };
    store(CFG + 4, command);
    assert_eq!(load(CFG + 4) & 7, command);
}

enum Access {
    Read,
    Write,
}

fn dma(access: Access, io: usize, bytes: u32, faults: u32) {
    let (src, dst, cmd) = match access {
        Access::Read => (io, 0x40000, 1),
        Access::Write => (0x40000, io, 3),
    };
    assert_eq!(load(BAR + 0x98) & 1, 0);
    store(BAR + 0x80, src as u32);
    store(BAR + 0x88, dst as u32);
    store(BAR + 0x90, bytes);
    drain();
    store(BAR + 0x98, cmd);
    while load(BAR + 0x98) & 1 != 0 {
        core::hint::spin_loop();
    }
    drain();
    assert_eq!(load(SMMU + 0x60), 0);
    assert_eq!(load(SMMU + 0xa8), faults);
}

fn revoke() {
    set64(leaf(DEVICE_TX), 0);
    set64(leaf(DEVICE_RX), 0);
    // TLBI_S12_VMALL for VMID 1, then CMD_SYNC. Wait for both retirements.
    set64(COMMANDS, 0x28 | (1 << 32));
    set64(COMMANDS + 16, 0x46);
    drain();
    store(SMMU + 0x98, 2);
    while load(SMMU + 0x9c) != 2 {
        assert_eq!(load(SMMU + 0x60), 0);
    }
    drain();
    assert_eq!(load(SMMU + 0x60), 0);
}

#[no_mangle]
extern "C" fn exercise() -> ! {
    use Access::{Read, Write};
    store(UART + 0x30, 0x301);
    initialise();
    checkpoint(b'A');
    dma(Write, DEVICE_TX, 4, 1);
    dma(Read, DEVICE_TX, PAGE as u32, 1);
    dma(Write, DEVICE_RX, PAGE as u32, 1);
    dma(Write, GUARD, 4, 2);
    checkpoint(b'B');
    master(false);
    revoke();
    checkpoint(b'C');
    page(RX, 0x5555_5555);
    master(true);
    dma(Write, DEVICE_RX, 4, 3);
    dma(Read, DEVICE_TX, 4, 4);
    master(false);
    checkpoint(b'D');
    page(RX, 0);
    page(TX, 0);
    checkpoint(b'E');
    page(RX, 0x6d6d_6d6d);
    master(true);
    dma(Write, DEVICE_RX, 4, 5);
    master(false);
    checkpoint(b'F');
    page(RX, 0);
    drain();
    finish(b'.')
}
