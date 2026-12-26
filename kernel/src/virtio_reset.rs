//! A device still owns its rings until a zero status read confirms reset.
const POLLS: usize = 65_536;

pub fn reset(write: impl FnOnce(), barrier: impl Fn(), mut status: impl FnMut() -> u32) -> bool {
    write();
    barrier();
    for _ in 0..POLLS {
        if status() == 0 {
            barrier();
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    #[test]
    fn require_zero_after_reset_and_fence_before_reuse() {
        let stage = Cell::new(0);
        let mut reads = 0;
        assert!(reset(
            || stage.set(1),
            || stage.set(stage.get() + 1),
            || {
                assert_eq!(stage.get(), 2);
                reads += 1;
                if reads == 3 {
                    0
                } else {
                    4
                }
            },
        ));
        assert_eq!((stage.get(), reads), (3, 3));
        let mut pending = 0;
        assert!(!reset(
            || {},
            || {},
            || {
                pending += 1;
                1
            }
        ));
        assert_eq!(pending, POLLS);
    }
}
