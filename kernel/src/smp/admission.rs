//! Registration and stop share a single modification order.
use core::sync::atomic::{AtomicU32, Ordering};

const STOPPING: u32 = 1 << 31;

const SEALED: u32 = 1 << 30;
const FLAGS: u32 = STOPPING | SEALED;

pub struct Admission(AtomicU32);

impl Admission {
    pub const fn new() -> Self {
        Self(AtomicU32::new(1))
    }

    pub fn online(&self) -> u32 {
        self.0.load(Ordering::Acquire) & !FLAGS
    }

    pub fn join(&self, cpu: usize) -> bool {
        if !(1..4).contains(&cpu) {
            return false;
        }
        self.0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |mask| {
                (mask & (FLAGS | (1 << cpu)) == 0).then_some(mask | (1 << cpu))
            })
            .is_ok()
    }

    pub fn seal(&self, mask: u32) -> bool {
        self.0
            .compare_exchange(mask, mask | SEALED, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    // Only the boot owner may release the same fully parked membership.
    pub fn resume(&self, parked: u32) -> bool {
        if parked == 0 || parked & !0xe != 0 {
            return false;
        }
        let ready = SEALED | parked | 1;
        self.0
            .compare_exchange(ready | STOPPING, ready, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    pub fn stopping(&self) -> bool {
        self.0.load(Ordering::Acquire) & STOPPING != 0
    }

    pub fn close(&self) -> u32 {
        self.0.fetch_or(STOPPING, Ordering::AcqRel) & !(FLAGS | 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resume_requires_exact_membership_and_never_reopens_boot_admission() {
        for peers in (2..16).step_by(2) {
            let a = Admission::new();
            for cpu in 1..4 {
                if peers & (1 << cpu) != 0 {
                    assert!(a.join(cpu));
                    assert!(!a.join(cpu));
                }
            }
            assert!(!a.seal(1));
            assert!(a.seal(peers | 1));
            for _ in 0..4 {
                assert!(!a.resume(peers));
                assert_eq!(a.close(), peers);
                for wrong in 0..16 {
                    if wrong != peers {
                        assert!(!a.resume(wrong));
                    }
                }
                assert!(a.stopping());
                assert!(a.resume(peers));
                assert!(!a.stopping());
                for cpu in 0..=4 {
                    assert!(!a.join(cpu));
                }
                assert_eq!(a.online(), peers | 1);
            }
        }
    }

    #[test]
    fn stop_includes_only_confirmed_peers_and_rejects_late_arrivals() {
        for peers in (0..16).step_by(2) {
            let admission = Admission::new();
            assert!(!admission.stopping());
            for cpu in 1..4 {
                if peers & (1 << cpu) != 0 {
                    assert!(admission.join(cpu));
                }
            }
            assert_eq!(admission.close(), peers);
            assert!(admission.stopping());
            assert!(!admission.resume(peers));
            for cpu in 1..4 {
                assert!(!admission.join(cpu));
            }
            assert_eq!(admission.online(), peers | 1);
            assert_eq!(admission.close(), peers);
        }
    }
}
