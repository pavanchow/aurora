//! A mobile root is immutable between publication and the last local TLB flush.
use super::{active, zero_page, Space, MAX_ASPACES, PINNED, SPACES};
use crate::smp::{cpu_id, task_state::MAX, MAX_CPUS};
use core::ptr::addr_of_mut;
use core::sync::atomic::{AtomicUsize, Ordering};

const IDLE: usize = MAX_CPUS;
static OWNERS: [AtomicUsize; MAX] = [const { AtomicUsize::new(IDLE) }; MAX];

pub fn slot(id: usize) -> Option<usize> {
    (PINNED..MAX_ASPACES).contains(&id).then(|| id - PINNED)
}

pub(super) fn local(id: usize) -> bool {
    slot(id).is_some_and(|i| OWNERS[i].load(Ordering::Acquire) == cpu_id())
}

pub(super) fn reset() {
    for owner in &OWNERS {
        owner.store(IDLE, Ordering::Release);
    }
}

pub fn claim(i: usize) -> usize {
    assert_eq!(
        OWNERS[i].compare_exchange(IDLE, cpu_id(), Ordering::AcqRel, Ordering::Acquire),
        Ok(IDLE)
    );
    PINNED + i
}

pub fn stage(i: usize, code: &[u8], data: &[u8]) -> bool {
    assert_eq!(cpu_id(), 0);
    let id = claim(i);
    assert!(!unsafe { (*addr_of_mut!(SPACES).cast::<Space>().add(id)).used });
    if super::populate(id).is_none() {
        OWNERS[i].store(IDLE, Ordering::Release);
        return false;
    }
    assert!(super::write_code_bytes(id, code));
    assert!(super::write_data(id, data));
    assert!(super::activate(id));
    super::sync_code_icache();
    super::deactivate();
    release(id, false);
    true
}

pub fn unbind(id: usize) {
    assert!(local(id) && active().load(Ordering::Acquire) != id);
    let space = unsafe { &mut *addr_of_mut!(SPACES).cast::<Space>().add(id) };
    assert!(space.used && space.bound);
    space.bound = false;
}

pub fn release(id: usize, retire: bool) {
    assert!(local(id) && active().load(Ordering::Acquire) != id);
    let space = unsafe { &*addr_of_mut!(SPACES).cast::<Space>().add(id) };
    assert!(space.used && !space.bound);
    if retire {
        for page in [
            space.code,
            space.data,
            space.stack,
            space.root,
            space.l2,
            space.l3,
        ] {
            zero_page(page);
        }
    }
    OWNERS[slot(id).unwrap()].store(IDLE, Ordering::Release);
}

pub fn reap(i: usize) {
    assert_eq!(cpu_id(), 0);
    let id = claim(i);
    assert!(super::destroy(id));
    OWNERS[i].store(IDLE, Ordering::Release);
}
