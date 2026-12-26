use core::sync::atomic::{AtomicU32, Ordering};

pub struct Dispatch {
    pending: AtomicU32,
    returned: AtomicU32,
}

impl Dispatch {
    pub const fn new() -> Self {
        Self {
            pending: AtomicU32::new(0),
            returned: AtomicU32::new(0),
        }
    }

    // A static callback can be published twice in a row. Pointer equality cannot identify a job.
    pub fn publish(&self, mask: u32) {
        self.returned.store(0, Ordering::Relaxed);
        self.pending.store(mask, Ordering::Release);
    }

    pub fn claim(&self, cpu: usize) -> bool {
        let bit = 1 << cpu;
        self.pending.load(Ordering::Acquire) & bit != 0
            && self.pending.fetch_and(!bit, Ordering::AcqRel) & bit != 0
    }

    pub fn complete(&self, cpu: usize) {
        let bit = 1 << cpu;
        assert_eq!(self.returned.fetch_or(bit, Ordering::AcqRel) & bit, 0);
    }

    pub fn drained(&self, mask: u32) -> bool {
        self.returned.load(Ordering::Acquire) == mask
    }
}

pub const MAX_N: u32 = u16::MAX as u32;

pub fn stripe(mask: u32, cpu: usize) -> (usize, usize) {
    assert_ne!(mask & (1 << cpu), 0);
    let rank = (mask & ((1 << cpu) - 1)).count_ones();
    ((rank + 1) as usize, mask.count_ones() as usize)
}

pub fn subtotal(n: u32, mask: u32, cpu: usize) -> u64 {
    assert!((1..=MAX_N).contains(&n));
    let (first, step) = stripe(mask, cpu);
    if first > n as usize {
        return 0;
    }
    let count = (n as usize - first) / step + 1;
    (count * (2 * first + (count - 1) * step) / 2) as u64
}

pub fn relay_route(mask: u32) -> impl Iterator<Item = usize> {
    (0..4).filter(move |cpu| mask & (1 << cpu) != 0).chain([0])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_visits_peers_once_before_returning_home() {
        for mask in (3..16).step_by(2) {
            let hops = relay_route(mask).collect::<Vec<_>>();
            assert_eq!(hops.first(), Some(&0));
            assert_eq!(hops.last(), Some(&0));
            assert_eq!(hops.len(), mask.count_ones() as usize + 1);
            assert_eq!(hops.iter().fold(0, |a, cpu| a | (1 << cpu)), mask);
        }
    }

    #[test]
    fn dispatch_consumes_each_bit_once_even_on_immediate_reuse() {
        let work = Dispatch::new();
        for mask in [15, 15, 1, 5] {
            work.publish(mask);
            assert!(!work.drained(mask));
            for cpu in (0..4).rev() {
                if work.claim(cpu) {
                    assert_ne!(mask & (1 << cpu), 0);
                    assert!(!work.claim(cpu));
                    assert!(!work.drained(mask));
                    work.complete(cpu);
                } else {
                    assert_eq!(mask & (1 << cpu), 0);
                }
            }
            assert!(work.drained(mask));
        }
        work.publish(15);
        assert!(work.claim(1));
        work.complete(1);
        work.publish(0);
        assert!(work.drained(0));
        for cpu in 0..4 {
            assert!(!work.claim(cpu));
        }
    }

    #[test]
    fn stripes_cover_sparse_masks_and_small_inputs_exactly_once() {
        for mask in (1..16).step_by(2) {
            for n in [1, 2, 4, 17, 65535] {
                let mut values = Vec::new();
                for cpu in 0..4 {
                    if mask & (1 << cpu) == 0 {
                        continue;
                    }
                    let (first, step) = stripe(mask, cpu);
                    let terms = (first..=n as usize).step_by(step);
                    let expected: u64 = terms.clone().map(|x| x as u64).sum();
                    assert_eq!(subtotal(n, mask, cpu), expected);
                    values.extend(terms);
                }
                values.sort_unstable();
                assert!(values.into_iter().eq(1..=n as usize));
            }
        }
    }
}
