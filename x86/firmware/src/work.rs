use crate::kindling;
use core::alloc::{GlobalAlloc, Layout};
use core::mem::MaybeUninit;
use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

pub const SIZE: usize = 256 * 1024;
const STEPS: u64 = 4;

#[repr(align(4096))]
struct Storage(MaybeUninit<[u8; SIZE]>);
static mut STORAGE: Storage = Storage(MaybeUninit::zeroed());

fn start() -> *mut u8 {
    unsafe { (&raw mut STORAGE.0).cast() }
}

pub fn base() -> usize {
    start().addr()
}

struct Bump(AtomicUsize);

#[cfg_attr(target_os = "uefi", global_allocator)]
static HEAP: Bump = Bump(AtomicUsize::new(0));

unsafe impl GlobalAlloc for Bump {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let mut offset = 0;
        let claim = self.0.try_update(Relaxed, Relaxed, |used| {
            if used == 0 || layout.align() > align_of::<Storage>() {
                return None;
            }
            let mask = layout.align() - 1;
            offset = (used + mask) & !mask;
            offset.checked_add(layout.size()).filter(|&end| end <= SIZE)
        });
        if claim.is_ok() {
            start().add(offset)
        } else {
            ptr::null_mut()
        }
    }

    unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}
}

pub fn run(marker: &[u8; 32]) -> Result<u64, &'static str> {
    HEAP.0
        .compare_exchange(0, marker.len(), Relaxed, Relaxed)
        .map_err(|_| "USED")?;
    unsafe { start().cast::<[u8; 32]>().write_volatile(*marker) };
    compare(STEPS)
}

fn compare(limit: u64) -> Result<u64, &'static str> {
    let mut steps = 0;
    let result = kindling::run_source_metered("41 < 42;", limit, 8, 4096, 4096, 0, &mut steps)
        .map_err(|_| "KINDLING")?;
    if result.value != kindling::Outcome::Bool(true) || !result.output.is_empty() || steps != STEPS
    {
        return Err("RESULT");
    }
    Ok(steps)
}

// Terminal only. Allocation padding may be uninitialized, so avoid a byte slice.
pub fn scrub() -> bool {
    HEAP.0.store(SIZE, Relaxed);
    let p = start();
    let mut residue = 0;
    unsafe {
        for i in 0..SIZE {
            p.add(i).write_volatile(0);
        }
        for i in 0..SIZE {
            residue |= p.add(i).read_volatile();
        }
    }
    residue == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comparison_requires_four_steps() {
        assert_eq!(compare(3), Err("KINDLING"));
        assert_eq!(compare(4), Ok(4));
    }

    #[test]
    fn marker_alignment_exhaustion_and_terminal_scrub() {
        assert_eq!(base() % 4096, 0);
        let byte = Layout::new::<u8>();
        unsafe {
            assert!(HEAP.alloc(byte).is_null());
            start().write_bytes(0xa5, SIZE);
        }
        assert_eq!(run(&[0x5a; 32]), Ok(4));
        assert_eq!(run(&[0; 32]), Err("USED"));
        unsafe {
            let oversized = Layout::from_size_align(SIZE, 1).unwrap();
            let over_aligned = Layout::from_size_align(1, 8192).unwrap();
            assert!(HEAP.alloc(oversized).is_null());
            assert!(HEAP.alloc(over_aligned).is_null());
            assert_eq!(HEAP.alloc(byte).addr(), base() + 32);
            let rest = Layout::from_size_align(SIZE - 4096, 4096).unwrap();
            assert_eq!(HEAP.alloc(rest).addr(), base() + 4096);
            assert!(HEAP.alloc(byte).is_null());
            assert_eq!(start().cast::<[u8; 32]>().read(), [0x5a; 32]);
        }
        assert!(scrub());
        assert!(unsafe { core::slice::from_raw_parts(start(), SIZE) }
            .iter()
            .all(|&b| b == 0));
        assert_eq!(run(&[0; 32]), Err("USED"));
        assert!(unsafe { HEAP.alloc(byte) }.is_null());
    }
}
