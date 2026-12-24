//! BCM2711 RNG200 hardware random-number generator.
//!
//! Used only by the `raspi4` build. The peripheral registers and enable/health
//! bits follow the Linux `iproc-rng200` driver. The FIFO contains 32-bit words;
//! a caller can fill a key from it or fall back to the timer-jitter source.
//! This path is not compiled into the QEMU `virt` build.

use core::sync::atomic::{AtomicU8, Ordering};

const BASE: usize = 0xfe10_4000;
const RNG_CTRL: usize = 0x00;
const RNG_INT_STATUS: usize = 0x18;
const RNG_FIFO_DATA: usize = 0x20;
const RNG_FIFO_COUNT: usize = 0x24;
const RNG_CTRL_RNG_RBGEN_MASK: u32 = 0x1fff;
const RNG_CTRL_RNG_RBGEN_ENABLE: u32 = 0x1;
const RNG_MASTER_FAIL_LOCKOUT_IRQ: u32 = 0x8000_0000;
const RNG_NIST_FAIL_IRQ: u32 = 0x0000_0020;

static STATE: AtomicU8 = AtomicU8::new(0); // 0 = untried, 1 = ready, 2 = unavailable

#[inline]
unsafe fn rd(off: usize) -> u32 {
    ((BASE + off) as *const u32).read_volatile()
}

#[inline]
unsafe fn wr(off: usize, value: u32) {
    ((BASE + off) as *mut u32).write_volatile(value)
}

/// Enable the generator and see whether its FIFO ever presents a word. The
/// bounded spin avoids hanging on a machine that does not have the peripheral.
fn init_once() -> bool {
    unsafe {
        let ctrl = rd(RNG_CTRL);
        wr(RNG_CTRL, (ctrl & !RNG_CTRL_RNG_RBGEN_MASK) | RNG_CTRL_RNG_RBGEN_ENABLE);
        for _ in 0..250_000 {
            if rd(RNG_INT_STATUS) & (RNG_MASTER_FAIL_LOCKOUT_IRQ | RNG_NIST_FAIL_IRQ) != 0 {
                return false;
            }
            if rd(RNG_FIFO_COUNT) & 0xff != 0 {
                return true;
            }
            core::hint::spin_loop();
        }
    }
    false
}

/// Fill 32 bytes from RNG200. Returns false without claiming hardware entropy
/// if the generator is absent, unhealthy, or does not fill its FIFO in time.
pub fn fill(out: &mut [u8; 32]) -> bool {
    match STATE.load(Ordering::Relaxed) {
        2 => return false,
        0 => {
            if !init_once() {
                STATE.store(2, Ordering::Relaxed);
                return false;
            }
            STATE.store(1, Ordering::Relaxed);
        }
        _ => {}
    }
    let mut i = 0usize;
    unsafe {
        while i < out.len() {
            let mut spins = 0usize;
            while rd(RNG_FIFO_COUNT) & 0xff == 0 {
                if rd(RNG_INT_STATUS) & (RNG_MASTER_FAIL_LOCKOUT_IRQ | RNG_NIST_FAIL_IRQ) != 0
                    || spins >= 250_000
                {
                    STATE.store(2, Ordering::Relaxed);
                    return false;
                }
                spins += 1;
                core::hint::spin_loop();
            }
            let word = rd(RNG_FIFO_DATA);
            out[i..i + 4].copy_from_slice(&word.to_le_bytes());
            i += 4;
        }
    }
    true
}
