//! BCM2711 RNG200 hardware random-number generator.
//!
//! Used only by the `raspi4` build. The peripheral registers and enable/health
//! bits follow the Linux `iproc-rng200` driver. The FIFO contains 32-bit words;
//! a caller can fill a key from it or fall back to the timer-jitter source.
//! This path is not compiled into the QEMU `virt` build.
//!
//! The state machine is generic over its registers so the host test build can
//! exercise the exact code with a simulated FIFO. A hardware fail bit, a FIFO
//! timeout or a repeated output word poisons the source for the rest of the
//! boot: no later session key will claim hardware entropy from this device.

#[cfg(not(test))]
use core::ptr::addr_of_mut;

#[cfg(not(test))]
const BASE: usize = 0xfe10_4000;
const RNG_CTRL: usize = 0x00;
const RNG_INT_STATUS: usize = 0x18;
const RNG_FIFO_DATA: usize = 0x20;
const RNG_FIFO_COUNT: usize = 0x24;
const RNG_CTRL_RNG_RBGEN_MASK: u32 = 0x1fff;
const RNG_CTRL_RNG_RBGEN_ENABLE: u32 = 0x1;
const RNG_MASTER_FAIL_LOCKOUT_IRQ: u32 = 0x8000_0000;
const RNG_NIST_FAIL_IRQ: u32 = 0x0000_0020;
const SPIN_LIMIT: usize = 250_000;

pub trait RngRegs {
    fn read(&mut self, off: usize) -> u32;
    fn write(&mut self, off: usize, value: u32);
}

#[cfg(not(test))]
struct Mmio;

#[cfg(not(test))]
impl RngRegs for Mmio {
    #[inline]
    fn read(&mut self, off: usize) -> u32 {
        unsafe { ((BASE + off) as *const u32).read_volatile() }
    }

    #[inline]
    fn write(&mut self, off: usize, value: u32) {
        unsafe { ((BASE + off) as *mut u32).write_volatile(value) };
    }
}

pub struct Rng200<R: RngRegs> {
    regs: R,
    state: u8, // 0 = untried, 1 = ready, 2 = unavailable
    last_word: u32,
    have_last: bool,
}

impl<R: RngRegs> Rng200<R> {
    pub fn new(regs: R) -> Self {
        Self {
            regs,
            state: 0,
            last_word: 0,
            have_last: false,
        }
    }

    /// Enable the generator and see whether its FIFO ever presents a word. The
    /// bounded spin avoids hanging on a machine that does not have the peripheral.
    fn fail_bits(&mut self) -> bool {
        self.regs.read(RNG_INT_STATUS)
            & (RNG_MASTER_FAIL_LOCKOUT_IRQ | RNG_NIST_FAIL_IRQ)
            != 0
    }

    fn init_once(&mut self) -> bool {
        let ctrl = self.regs.read(RNG_CTRL);
        self.regs.write(
            RNG_CTRL,
            (ctrl & !RNG_CTRL_RNG_RBGEN_MASK) | RNG_CTRL_RNG_RBGEN_ENABLE,
        );
        for _ in 0..SPIN_LIMIT {
            if self.fail_bits() {
                return false;
            }
            if self.regs.read(RNG_FIFO_COUNT) & 0xff != 0 {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    fn fail(&mut self, out: &mut [u8; 32]) -> bool {
        self.state = 2;
        self.forget_last_word();
        crate::zeroize::bytes(out);
        false
    }

    /// Discard health history without re-enabling a poisoned source.
    pub fn forget_last_word(&mut self) {
        unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(self.last_word), 0) };
        self.have_last = false;
    }

    /// Fill 32 bytes from RNG200. Returns false without claiming hardware entropy
    /// if the generator is absent, unhealthy, repeats a word, or does not fill its
    /// FIFO in time. On any failure the destination is zeroed and the source stays
    /// unavailable for the rest of this boot.
    pub fn fill(&mut self, out: &mut [u8; 32]) -> bool {
        match self.state {
            2 => return self.fail(out),
            0 => {
                if !self.init_once() {
                    return self.fail(out);
                }
                self.state = 1;
            }
            _ => {}
        }
        let mut previous = self.have_last.then_some(self.last_word);
        for i in (0..=out.len()).step_by(4) {
            // A fail bit must not be hidden just because the FIFO already has
            // queued words. Check before every accepted word, not only on empty.
            if self.fail_bits() {
                return self.fail(out);
            }
            let mut spins = 0usize;
            while self.regs.read(RNG_FIFO_COUNT) & 0xff == 0 {
                if self.regs.read(RNG_INT_STATUS)
                    & (RNG_MASTER_FAIL_LOCKOUT_IRQ | RNG_NIST_FAIL_IRQ)
                    != 0
                    || spins >= SPIN_LIMIT
                {
                    return self.fail(out);
                }
                spins += 1;
                core::hint::spin_loop();
            }
            let word = self.regs.read(RNG_FIFO_DATA);
            // Continuous health test: a 32-bit word equal to its predecessor is
            // not acceptable output. The comparison persists across calls.
            if previous == Some(word) {
                return self.fail(out);
            }
            previous = Some(word);
            if i == out.len() {
                // Only the extra non-output sample may survive in the driver.
                self.last_word = word;
                self.have_last = true;
            } else {
                out[i..i + 4].copy_from_slice(&word.to_le_bytes());
            }
        }
        if self.fail_bits() {
            return self.fail(out);
        }
        true
    }
}

#[cfg(not(test))]
static mut RNG: Option<Rng200<Mmio>> = None;

/// Fill 32 bytes from RNG200. See `Rng200::fill` for the health and failure rules.
#[cfg(not(test))]
pub fn fill(out: &mut [u8; 32]) -> bool {
    unsafe {
        let slot = &mut *addr_of_mut!(RNG);
        if slot.is_none() {
            *slot = Some(Rng200::new(Mmio));
        }
        slot.as_mut().unwrap().fill(out)
    }
}

/// Both wipes clear the non-output sample and preserve the failure latch.
#[cfg(not(test))]
pub fn on_wipe() {
    unsafe {
        let slot = &mut *addr_of_mut!(RNG);
        if let Some(driver) = slot.as_mut() {
            driver.forget_last_word();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        words: [u32; 9],
        available: usize,
        next: usize,
        status: u32,
        ctrl: u32,
        fail_after_word: Option<usize>,
    }

    impl Fake {
        fn with_words(words: [u32; 9]) -> Self {
            Self {
                words,
                available: 9,
                next: 0,
                status: 0,
                ctrl: 0,
                fail_after_word: None,
            }
        }
    }

    impl RngRegs for Fake {
        fn read(&mut self, off: usize) -> u32 {
            match off {
                RNG_CTRL => self.ctrl,
                RNG_INT_STATUS => self.status,
                RNG_FIFO_COUNT => {
                    if self.available > self.next {
                        (self.available - self.next) as u32
                    } else {
                        0
                    }
                }
                RNG_FIFO_DATA => {
                    let w = self.words[self.next];
                    self.next += 1;
                    if self.fail_after_word == Some(self.next) {
                        self.status |= RNG_NIST_FAIL_IRQ;
                    }
                    w
                }
                _ => 0,
            }
        }

        fn write(&mut self, off: usize, value: u32) {
            if off == RNG_CTRL {
                self.ctrl = value;
            }
        }
    }

    fn good_words() -> [u32; 9] {
        [
            0x1020_3040,
            0x5060_7080,
            0x90a0_b0c0,
            0xd0e0_f001,
            0x1234_5678,
            0x9abc_def0,
            0x0f1e_2d3c,
            0x4b5a_6978,
            0x0102_0304,
        ]
    }

    fn good_bytes() -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, w) in good_words()[..8].iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }

    #[test]
    fn rng200_fills_from_simulated_fifo() {
        let mut d = Rng200::new(Fake::with_words(good_words()));
        let mut out = [0u8; 32];
        assert!(d.fill(&mut out));
        assert_eq!(out, good_bytes());
        assert_eq!(d.state, 1);
        assert_eq!(d.regs.ctrl & RNG_CTRL_RNG_RBGEN_ENABLE, 1);
    }

    #[test]
    fn rng200_fail_bits_are_sticky() {
        let mut fake = Fake::with_words(good_words());
        fake.status = RNG_MASTER_FAIL_LOCKOUT_IRQ;
        let mut d = Rng200::new(fake);
        let mut out = [0x55; 32];
        assert!(!d.fill(&mut out));
        assert_eq!(out, [0; 32]);
        assert_eq!(d.state, 2);
        d.regs.status = 0;
        out = [0x66; 32];
        assert!(!d.fill(&mut out), "a poisoned source must not be retried");
        assert_eq!(out, [0; 32], "even the poisoned branch must zero a dirty buffer");
    }

    #[test]
    fn rng200_nist_fail_bit_is_sticky() {
        let mut fake = Fake::with_words(good_words());
        fake.status = RNG_NIST_FAIL_IRQ;
        let mut d = Rng200::new(fake);
        let mut out = [0u8; 32];
        assert!(!d.fill(&mut out));
        assert_eq!(out, [0u8; 32]);
        assert_eq!(d.state, 2);
    }

    #[test]
    fn rng200_fifo_starvation_fails_closed() {
        let mut fake = Fake::with_words(good_words());
        fake.available = 0;
        let mut d = Rng200::new(fake);
        let mut out = [0x77; 32];
        assert!(!d.fill(&mut out));
        assert_eq!(out, [0; 32]);
        assert_eq!(d.state, 2);
    }

    #[test]
    fn rng200_partial_fill_failure_zeroes_output() {
        let mut fake = Fake::with_words(good_words());
        fake.fail_after_word = Some(1);
        let mut d = Rng200::new(fake);
        let mut out = [0x55; 32];
        assert!(!d.fill(&mut out));
        assert_eq!(out, [0; 32], "a partial hardware fill must not be used");
        assert_eq!(d.state, 2);
    }

    #[test]
    fn rng200_duplicate_word_health_check() {
        let mut words = good_words();
        words[1] = words[0];
        let mut d = Rng200::new(Fake::with_words(words));
        let mut out = [0x33; 32];
        assert!(!d.fill(&mut out));
        assert_eq!(out, [0; 32]);
        assert_eq!(d.state, 2);
    }

    #[test]
    fn rng200_fail_bit_with_queued_words_is_not_ignored() {
        let mut d = Rng200::new(Fake::with_words(good_words()));
        let mut out = [0u8; 32];
        assert!(d.fill(&mut out));
        d.regs.next = 0;
        d.regs.available = 9;
        d.regs.status = RNG_NIST_FAIL_IRQ;
        let mut dirty = [0x88; 32];
        assert!(!d.fill(&mut dirty));
        assert_eq!(dirty, [0; 32]);
        assert_eq!(d.state, 2);
    }

    #[test]
    fn rng200_fail_after_final_word_is_caught() {
        let mut fake = Fake::with_words(good_words());
        fake.fail_after_word = Some(8);
        let mut d = Rng200::new(fake);
        let mut out = [0x44; 32];
        assert!(!d.fill(&mut out), "final-word fail must reject the whole key");
        assert_eq!(out, [0; 32]);
        assert_eq!(d.state, 2);
    }

    #[test]
    fn rng200_forget_last_word_allows_reuse_without_clearing_fail_state() {
        let mut d = Rng200::new(Fake::with_words(good_words()));
        let mut out = [0u8; 32];
        assert!(d.fill(&mut out));
        d.regs.next = 0;
        d.regs.words[0] = d.last_word;
        let mut repeated = [0u8; 32];
        assert!(!d.fill(&mut repeated), "duplicate across calls must fail");
        assert_eq!(d.state, 2);
        d.forget_last_word();
        assert_eq!(d.state, 2, "history scrub must not unhook a poisoned source");
    }

    #[test]
    fn rng200_retains_only_a_checked_non_output_sample() {
        let mut driver = Rng200::new(Fake::with_words(good_words()));
        let mut out = [0; 32];
        assert!(driver.fill(&mut out));
        assert_eq!(driver.regs.next, 9);
        assert_eq!(driver.last_word, good_words()[8]);
        assert_eq!(out, good_bytes());
        driver.regs.next = 0;
        driver.regs.fail_after_word = Some(4);
        assert!(!driver.fill(&mut out));
        assert_eq!((driver.have_last, driver.last_word, out), (false, 0, [0; 32]));
    }

    #[test]
    fn rng200_missing_repeated_or_unhealthy_discard_rejects_entire_draw() {
        for mode in 0..3 {
            let mut regs = Fake::with_words(good_words());
            match mode {
                0 => regs.available = 8,
                1 => regs.words[8] = regs.words[7],
                _ => regs.fail_after_word = Some(9),
            }
            let mut driver = Rng200::new(regs);
            let mut out = [0x88; 32];
            assert!(!driver.fill(&mut out));
            assert_eq!((driver.have_last, driver.last_word, out), (false, 0, [0; 32]));
            assert_eq!(driver.state, 2);
        }
    }

    #[test]
    fn rng200_duplicate_check_spans_calls() {
        let mut first = Rng200::new(Fake::with_words(good_words()));
        let mut out = [0u8; 32];
        assert!(first.fill(&mut out));
        assert_eq!(out, good_bytes());
        let mut words = good_words();
        words[0] = good_words()[8];
        // Deliberately bypass `new` so the previous word state survives. This is
        // the same object state the kernel's static driver keeps across calls.
        first.regs.words = words;
        first.regs.next = 0;
        first.regs.available = 9;
        assert!(!first.fill(&mut out));
        assert_eq!(out, [0; 32]);
        assert_eq!(first.state, 2);
    }
}
