//! Pi selftest only. Observe physical frames at EL2 without the EL1 page tables.

use crate::{exceptions, mem, net, println, rtc, wipe};
use core::arch::{asm, global_asm};

global_asm!(
    r#"
.pushsection .text.pi_observer, "ax"
.balign 2048
.global pi_observer_vectors
pi_observer_vectors:
    .rept 8
    b .Lunexpected
    .balign 128
    .endr
    b .Lobserve
    .balign 128
    .rept 7
    b .Lunexpected
    .balign 128
    .endr
.Lunexpected:
    wfe
    b .Lunexpected
.Lobserve:
    mrs x1, esr_el2
    ldr w2, =0x5a004a11
    cmp w1, w2
    b.ne .Lunexpected
    mrs x1, sctlr_el2
    tst x1, #1
    b.ne .Lunexpected
    ldr x1, =__frames_start
    ldr x2, =__frames_end
    mov x0, xzr
    dsb sy
1:
    ldr x3, [x1], #8
    cmp x3, #0
    cinc x0, x0, ne
    cmp x1, x2
    b.lo 1b
    dsb sy
    eret
    .ltorg
.popsection
"#
);

fn nonzero_words() -> usize {
    let count;
    unsafe {
        asm!(
            "hvc #0x4a11",
            out("x0") count, out("x1") _, out("x2") _, out("x3") _,
            options(nostack),
        );
    }
    count
}

pub fn check_devices() {
    assert!(!net::init());
    #[cfg(not(feature = "raspi4-ds3231"))]
    {
        assert!(rtc::now_unix().is_none());
        println!("[pi] no wall clock, virtio-net disabled");
    }
    #[cfg(feature = "raspi4-ds3231")]
    {
        assert!(rtc::now_unix().is_some());
        println!("[pi] external DS3231 calendar read, virtio-net disabled");
    }
    #[cfg(feature = "raspi4-hw-selftest")]
    {
        let rev = unsafe { (0xfd58_0000 as *const u32).read_volatile() };
        #[cfg(not(feature = "raspi4-genet"))]
        {
            println!("[pi] GENET SYS_REV_CTRL={:#010x} (no DMA enabled)", rev);
            assert!(matches!((rev >> 24) & 15, 6 | 7));
        }
        #[cfg(feature = "raspi4-genet")]
        net::genet::check_link(rev);
    }
}

pub fn measure_wipe() {
    let (start, end) = mem::frame_pool_range();
    assert_eq!(end - start, 32 << 20);
    assert_eq!(mem::frames_free(), mem::frames_total());
    let (before, after) = exceptions::without_irqs(|| {
        for p in (start..end).step_by(8) {
            unsafe { (p as *mut u64).write_volatile(0xa5a5_a5a5_a5a5_a5a5) };
        }
        for p in (start..end).step_by(64) {
            unsafe { asm!("dc civac, {}", in(reg) p, options(nostack)) };
        }
        let before = nonzero_words();
        let _ = wipe::wipe();
        (before, nonzero_words())
    });
    println!(
        "[pi-el2] frame bytes={} nonzero words before={} after={}",
        end - start,
        before,
        after
    );
    assert_eq!(before, (end - start) / 8);
    assert_eq!(after, 0);
    #[cfg(feature = "raspi4-hw-selftest")]
    check_restart();
}

#[cfg(feature = "raspi4-hw-selftest")]
fn check_restart() {
    use crate::{aspace, session, smp};

    assert_eq!(smp::parked_mask(), 0xe);
    assert_eq!(smp::users::sum(100), None);
    let id = session::start();
    let mask = smp::running_mask();
    assert_eq!(mask, 0xf);
    assert_eq!(smp::parked_mask(), 0);
    let sum = smp::users::sum(100).expect("parallel sum");
    assert_eq!(sum, 5050);
    println!(
        "[pi-restart] session={} mask={:#x} n=100 sum={}",
        id, mask, sum
    );
    wipe::wipe();
    let parked = smp::parked_mask();
    let (pages, bound) = aspace::peer_wipe_evidence();
    assert_eq!((parked, pages, bound), (0xe, 36, 0));
    assert_eq!(mem::frames_free(), mem::frames_total());
    assert_eq!(smp::users::sum(100), None);
    println!(
        "[pi-restart] stop={:#x} zero-pages={} bound={} inactive denied",
        parked, pages, bound
    );
}
