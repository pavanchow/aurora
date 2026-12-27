//! Single-CPU handoff. Until the terminal path there are no asynchronous device interrupts.
use crate::memory::{Layout, PAGE, STACK_PAGES};
use core::arch::{asm, global_asm, x86_64::__cpuid};

pub fn emulator() -> bool {
    let id = __cpuid(0x40000000);
    (id.ebx, id.ecx, id.edx) == (0x54474354, 0x43544743, 0x47435447)
        && __cpuid(0x80000001).edx & (1 << 20) != 0
}

#[repr(C, packed)]
struct Descriptor {
    limit: u16,
    addr: usize,
}

#[no_mangle]
static mut CLEAN_TOP: usize = 0;

unsafe extern "win64" {
    fn fault_entry() -> !;
    fn erase(status: usize) -> !;
}

global_asm!(
    ".text",
    "fault_entry:",
    "mov ecx, 2",
    "erase:",
    "cli",
    "cld",
    "mov rsp, qword ptr [rip + CLEAN_TOP]",
    "mov r8d, ecx",
    "lea rdi, [rsp - {distance}]",
    "mov ecx, {count}",
    "xor eax, eax",
    "rep stosq",
    "mfence",
    "mov ecx, r8d",
    "xor ebx, ebx",
    "xor edx, edx",
    "xor edi, edi",
    "xor esi, esi",
    "xor ebp, ebp",
    "xor r8d, r8d",
    "xor r9d, r9d",
    "xor r10d, r10d",
    "xor r11d, r11d",
    "xor r12d, r12d",
    "xor r13d, r13d",
    "xor r14d, r14d",
    "xor r15d, r15d",
    "sub rsp, 32",
    "call {complete}",
    "ud2",
    distance=const (STACK_PAGES+1+crate::memory::CLEANUP_PAGES)*PAGE,
    count=const STACK_PAGES*PAGE/8,
    complete=sym crate::complete,
);

pub fn finish(status: usize) -> ! {
    unsafe { erase(status) }
}

pub fn panic() -> ! {
    if unsafe { CLEAN_TOP } == 0 {
        crate::serial::exit(10)
    }
    finish(3)
}

pub unsafe fn enter(layout: Layout) -> ! {
    // All vectors land on IST1 so a stack guard fault can still abandon the session.
    let base = layout.descriptors();
    let tss = base + 128;
    let gdt = base as *mut u64;
    gdt.add(1).write(0x00af9b000000ffff);
    gdt.add(2).write(0x00cf93000000ffff);
    gdt.add(3)
        .write(103 | ((tss as u64 & 0xffffff) << 16) | (0x89 << 40) | ((tss as u64 >> 24) << 56));
    gdt.add(4).write(0);
    ((tss + 36) as *mut usize).write_unaligned(layout.clean_top());
    ((tss + 102) as *mut u16).write(104);
    let idt = (base + PAGE) as *mut u64;
    let handler = fault_entry as *const () as u64;
    for i in 0..256 {
        idt.add(2 * i).write(
            (handler & 0xffff)
                | (8 << 16)
                | (1 << 32)
                | (0x8e << 40)
                | ((handler & 0xffff0000) << 32),
        );
        idt.add(2 * i + 1).write(handler >> 32);
    }
    let gdtr = Descriptor {
        limit: 39,
        addr: base,
    };
    let idtr = Descriptor {
        limit: 4095,
        addr: base + PAGE,
    };
    CLEAN_TOP = layout.clean_top();
    asm!(
        "cli", "cld",
        "mov ecx, 0xc0000080", "rdmsr", "or eax, 0x800", "wrmsr",
        "mov rax, cr0", "or rax, 0x10000", "mov cr0, rax",
        "mov rax, cr4", "and rax, -129", "mov cr4, rax",
        "lgdt [r8]", "lidt [r9]",
        "mov rsp, r10",
        "mov cr3, r11",
        "push 8","lea rax, [rip+2f]","push rax","retfq","2:",
        "mov ax, 16","mov ds, ax","mov es, ax","mov ss, ax",
        "mov ax, 24","ltr ax",
        "mov rcx, r10","sub rsp, 32","call {entry}","ud2",
        in("r8") &gdtr, in("r9") &idtr, in("r10") layout.stack_top(), in("r11") layout.root(),
        entry=sym crate::native, options(noreturn)
    )
}
