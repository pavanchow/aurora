//! Registration and stop share a single modification order.
use core::sync::atomic::{AtomicU32, Ordering};

const STOPPING: u32 = 1 << 31;

pub struct Admission(AtomicU32);

impl Admission {
    pub const fn new() -> Self {
        Self(AtomicU32::new(1))
    }

    pub fn online(&self) -> u32 {
        self.0.load(Ordering::Acquire) & !STOPPING
    }

    pub fn join(&self, cpu: usize) -> bool {
        self.0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |mask| {
                (mask & STOPPING == 0).then_some(mask | (1 << cpu))
            })
            .is_ok()
    }

    pub fn stopping(&self) -> bool {
        self.0.load(Ordering::Acquire) & STOPPING != 0
    }

    pub fn close(&self) -> u32 {
        self.0.fetch_or(STOPPING, Ordering::AcqRel) & !(STOPPING | 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            for cpu in 1..4 {
                assert!(!admission.join(cpu));
            }
            assert_eq!(admission.online(), peers | 1);
            assert_eq!(admission.close(), peers);
        }
    }
}
