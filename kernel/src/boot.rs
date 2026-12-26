//! Boot entry. Parks secondary cores, drops from EL2 to EL1 if needed, sets up
//! the stack, zeroes BSS, then calls into Rust at `kernel_main`.

use core::arch::global_asm;

global_asm!(
    r#"
.section .text.boot
.global _start
_start:
    // Only the primary core (affinity 0) proceeds; park the rest.
    mrs     x0, mpidr_el1
    and     x0, x0, #0xff
    cbnz    x0, .Lpark

    mov     w3, #0x41
    bl      arm_probe
    // On the real BCM2711 this arms a 15 s PM watchdog before touching
    // anything that can hang. It is a no-op stub in every other build.
    bl      arm_early_watchdog

    // Which exception level did QEMU drop us in? QEMU's raspi4 model
    // starts at EL3; set up the non-secure state and drop to EL2 first.
    mrs     x0, CurrentEL
    lsr     x0, x0, #2
    cmp     x0, #3
    b.ne    .Lcheck_el2

    // SCR_EL3: NS=1, HCE=1, RW=1. DAIF masked EL2h return frame.
    mov     x0, #0x501
    msr     scr_el3, x0
    mov     x0, #0x3c9
    msr     spsr_el3, x0
    adr     x0, .Lcheck_el2
    msr     elr_el3, x0
    eret

.Lcheck_el2:
    mov     w3, #0x42
    bl      arm_probe
    mrs     x0, CurrentEL
    lsr     x0, x0, #2
    cmp     x0, #2
    b.ne    .Lin_el1

    // ---- We are in EL2: configure and eret down to EL1h ----
    // EL1 runs in AArch64.
    mov     x0, #(1 << 31)          // HCR_EL2.RW
    orr     x0, x0, #(1 << 1)       // HCR_EL2.SWIO
    msr     hcr_el2, x0

    .if {observer}
    ldr     x0, =pi_observer_vectors
    msr     vbar_el2, x0
    isb
    .endif

    // Let EL1 use the physical counter/timer, no virtual offset.
    mrs     x0, cnthctl_el2
    orr     x0, x0, #3              // EL1PCTEN | EL1PCEN
    msr     cnthctl_el2, x0
    msr     cntvoff_el2, xzr

    // Sane SCTLR_EL1 (MMU/caches off, reserved bits set).
    ldr     x0, =0x30d00800
    msr     sctlr_el1, x0

    // Return to EL1h with DAIF masked; resume at .Lin_el1.
    mov     x0, #0x3c5             // EL1h, D/A/I/F masked
    msr     spsr_el2, x0
    adr     x0, .Lin_el1
    msr     elr_el2, x0
    eret

.Lin_el1:
    mov     w3, #0x43
    bl      arm_probe
    // Allow FP/SIMD at EL1 only (CPACR_EL1.FPEN = 0b01). The kernel's Rust code
    // can use FP registers, but an EL0 task attempting FP/SIMD traps (EC 0x07)
    // and is killed rather than leaking unsaved vector state across tasks.
    mov     x0, #(1 << 20)
    msr     cpacr_el1, x0
    isb

    // Install the exception vector table.
    ldr     x0, =vector_table
    msr     vbar_el1, x0
    isb

    // Set up the boot stack.
    ldr     x0, =__stack_top
    mov     sp, x0
    mov     w3, #0x44
    bl      arm_probe

    // Zero the BSS.
    ldr     x0, =__bss_start
    ldr     x1, =__bss_end
.Lbss:
    cmp     x0, x1
    b.hs    .Lbss_done
    str     xzr, [x0], #8
    b       .Lbss
.Lbss_done:
    mov     w3, #0x45
    bl      arm_probe

    mov     w3, #0x46
    bl      arm_probe
    bl      kernel_main

.Lpark:
    wfe
    b       .Lpark
"#,
    observer = const cfg!(feature = "raspi4-selftest") as u8,
);


// Real-board early watchdog. 20 s in PM_WDOG ticks, then a full reset. The
// one-shot tryboot flag is already cleared, so a failed boot returns to the
// normal Linux config and its text. Must not use the stack; callable very early.
#[cfg(feature = "raspi4-early-watchdog")]
global_asm!(
    r#"
.global arm_probe
arm_probe:
    ldr     x4, =0x50000000
    strb    w3, [x4]
    ret

.global arm_early_watchdog
arm_early_watchdog:
    ldr     x0, =0xfe100000
    ldr     w1, =0x5a0f0000       // PM_PASSWORD | (15 s << 16)
    str     w1, [x0, #0x24]       // PM_WDOG
    ldr     w1, [x0, #0x1c]       // PM_RSTC
    bic     w1, w1, #0x30         // clear WRCFG
    ldr     w2, =0x5a000020       // PM_PASSWORD | full reset
    orr     w1, w1, w2
    str     w1, [x0, #0x1c]
    ret
"#
);

#[cfg(not(feature = "raspi4-early-watchdog"))]
global_asm!(
    r#"
.global arm_probe
arm_probe:
    ret

.global arm_early_watchdog
arm_early_watchdog:
    ret
"#
);
