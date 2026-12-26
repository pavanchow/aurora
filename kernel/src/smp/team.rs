//! CPU-local schedulers share only a signed plan and atomic channels.
use super::handoff::Page;
use super::routes::{Routes, DENIED, MAX};
use super::{active, close, cohort, cpu_id, dispatch, running_mask, work, Cohort};
use crate::bundle::{VerifiedParallel, MAX_CODE, MAX_DATA};
use crate::{aspace, exceptions, mem, ptable, runqueue, sched, session, syscall};
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU8, Ordering};
use exceptions::TrapFrame;
const OK: u8 = 1;
const FAILED: u8 = 2;
const FAULT: u8 = 3;
const TIMEOUT: u8 = 4;
const MOVING: u8 = 5;
struct Saved {
    data: usize,
    stack: usize,
    frame: Option<TrapFrame>,
}
const _: () = assert!(size_of::<Saved>() <= ptable::PAGE_SIZE);

struct Team {
    second: bool,
    saved: [usize; MAX],
    slots: [AtomicU8; MAX],
    plan: Routes,
    mask: u32,
    code: [u8; MAX_CODE],
    data: [u8; MAX_DATA],
    outcomes: [AtomicU8; MAX],
}
const _: () = assert!(size_of::<Team>() <= ptable::PAGE_SIZE);
static CURRENT: AtomicPtr<Team> = AtomicPtr::new(core::ptr::null_mut());
// Never reuse a channel namespace across wipes in one boot.
static EPOCH: AtomicU32 = AtomicU32::new(0);
static TASKS: Cohort = Cohort {
    launch: || with_team(Team::launch),
    exit: |status| with_team(|t| t.finish(t.caller(), if status == 0 { OK } else { FAILED })),
    fault: |_, _| with_team(|t| t.finish(t.caller(), FAULT)),
};
#[cfg(feature = "smp-stop-test")]
static CANCEL: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "smp-stop-test")]
pub(in crate::smp) fn arm_cancel() {
    CANCEL.store(0x10, Ordering::Release);
}
pub(super) fn forget() {
    CURRENT.store(core::ptr::null_mut(), Ordering::Release);
}
fn with_team<R>(f: impl FnOnce(&Team) -> R) -> R {
    let p = CURRENT.load(Ordering::Acquire);
    assert!(!p.is_null());
    f(unsafe { &*p })
}
pub fn exchange(peer: u64, send: Option<u64>) -> u64 {
    if !cohort().is_some_and(|c| core::ptr::eq(c, &TASKS))
        || sched::current_caps() & session::CAP_MSG == 0
    {
        return DENIED;
    }
    let result = with_team(|t| t.plan.exchange(t.caller(), peer, send));
    #[cfg(feature = "smp-stop-test")]
    if send.is_some() && result == 0 && CANCEL.load(Ordering::Acquire) != 0 {
        CANCEL.fetch_or(1 << cpu_id(), Ordering::AcqRel);
    }
    result
}
pub fn move_task(frame: &TrapFrame) -> bool {
    if !cohort().is_some_and(|c| core::ptr::eq(c, &TASKS)) || !sched::resumable(frame) {
        return false;
    }
    with_team(|t| {
        if t.second || t.mask == 1 {
            return false;
        }
        let id = t.caller();
        let (code, _) = t.plan.image(id, &t.code, &t.data);
        if frame.elr as usize >= aspace::code_va() + code.len()
            || !aspace::access_ok(aspace::data_va(), ptable::PAGE_SIZE, false)
            || !aspace::access_ok(aspace::stack_page_va(), ptable::PAGE_SIZE, false)
        {
            return false;
        }
        // Each member has one writer before drain and one reader in the next dispatch.
        unsafe {
            let saved = &mut *(t.saved[id] as *mut Saved);
            core::ptr::copy_nonoverlapping(
                aspace::data_va() as *const u8,
                saved.data as *mut u8,
                ptable::PAGE_SIZE,
            );
            core::ptr::copy_nonoverlapping(
                aspace::stack_page_va() as *const u8,
                saved.stack as *mut u8,
                ptable::PAGE_SIZE,
            );
            saved.frame = Some(*frame);
        }
        assert_eq!(t.outcomes[id].swap(MOVING, Ordering::Release), 0);
        true
    })
}

impl Team {
    fn first(&self) -> usize {
        (work::stripe(self.mask, cpu_id()).0 - 1) * self.plan.width
    }
    fn caller(&self) -> usize {
        let slot = runqueue::local_slot(cpu_id(), sched::current_id()).unwrap();
        assert!((1..=self.plan.width).contains(&slot));
        self.slots[self.first() + slot - 1].load(Ordering::Acquire) as usize
    }
    fn finish(&self, id: usize, status: u8) {
        self.plan.retire(id);
        assert_eq!(self.outcomes[id].swap(status, Ordering::Release), 0);
    }
    fn spawn(&self, id: usize) -> Option<usize> {
        let (code, data) = self.plan.image(id, &self.code, &self.data);
        let caps = if self.plan.enabled(id) {
            session::CAP_MSG
        } else {
            0
        };
        let space = aspace::create()?;
        let result = (|| {
            if !aspace::write_code_bytes(space, code)
                || !aspace::write_data(space, data)
                || !aspace::activate(space)
            {
                return None;
            }
            aspace::sync_code_icache();
            aspace::deactivate();
            if self.second {
                let saved = unsafe { &*(self.saved[id] as *const Saved) };
                let mut frame = saved.frame?;
                let page =
                    |p| unsafe { core::slice::from_raw_parts(p as *const u8, ptable::PAGE_SIZE) };
                if !aspace::write_data(space, page(saved.data))
                    || !aspace::write_stack(space, page(saved.stack))
                {
                    return None;
                }
                frame.x[0] = cpu_id() as u64;
                return sched::resume_user(space, frame, caps);
            }
            sched::spawn_user_with_caps(
                space,
                aspace::code_va(),
                aspace::stack_top_va(),
                aspace::data_va(),
                data.len(),
                self.plan.token(id) as usize,
                caps,
            )
        })();
        if result.is_none() {
            assert!(aspace::destroy(space));
        }
        result
    }
    fn launch(&self) {
        let cpu = cpu_id();
        let first = self.first();
        assert_eq!(sched::task_count(), 1);
        let source = if self.second {
            (first + self.plan.count - self.plan.width) % self.plan.count
        } else {
            first
        };
        let mut occupied = 0;
        exceptions::without_irqs(|| {
            for id in source..source + self.plan.width {
                if self.second {
                    if self.outcomes[id].load(Ordering::Acquire) != MOVING {
                        continue;
                    }
                    self.outcomes[id].store(0, Ordering::Release);
                }
                let Some(task) = self.spawn(id) else {
                    self.finish(id, FAILED);
                    continue;
                };
                self.slots[first + occupied].store(id as u8, Ordering::Release);
                occupied += 1;
                assert_eq!(task, runqueue::task_id(cpu, occupied));
            }
        });
        let frequency: u64;
        unsafe { core::arch::asm!("mrs {}, cntfrq_el0",out(reg)frequency) };
        let now = || {
            let v: u64;
            unsafe { core::arch::asm!("mrs {}, cntpct_el0",out(reg)v) };
            v
        };
        #[cfg(feature = "smp-stop-test")]
        let frequency = if CANCEL.load(Ordering::Acquire) != 0 {
            30 * frequency
        } else {
            frequency
        };
        let start = now();
        while sched::task_count() > 1 {
            #[cfg(feature = "smp-stop-test")]
            if cpu == 0 && CANCEL.load(Ordering::Acquire) == 0x1f {
                crate::println!("[team] queued on all four CPUs");
                assert_eq!(crate::uart::getc(), b'W');
                CANCEL.store(0, Ordering::Release);
                crate::wipe::handoff(crate::wipe::Next::Shell);
            }
            if now().wrapping_sub(start) >= frequency {
                exceptions::without_irqs(|| {
                    for i in 0..occupied {
                        if sched::kill_task(runqueue::task_id(cpu, i + 1)) {
                            self.finish(
                                self.slots[first + i].load(Ordering::Acquire) as usize,
                                TIMEOUT,
                            );
                        }
                    }
                });
                break;
            }
            syscall::sys_yield();
        }
        assert_eq!(sched::task_count(), 1);
        assert_eq!(aspace::active_range(), (0, 0));
    }
    fn report(&self) -> super::workload::Report {
        let mut r = super::workload::Report::default();
        for (id, out) in self.outcomes[..self.plan.count].iter().enumerate() {
            let bit = 1 << id;
            match out.load(Ordering::Acquire) {
                OK => r.ok |= bit,
                FAILED => r.failed |= bit,
                FAULT => r.fault |= bit,
                TIMEOUT => r.timeout |= bit,
                _ => panic!("missing team result"),
            }
        }
        r
    }
}
pub(super) fn run(input: VerifiedParallel<'_>) -> Option<super::workload::Report> {
    let (mask, code, data, team) = input.into_parts();
    if !team
        || cpu_id() != 0
        || active()
        || mask != running_mask()
        || !session::has_cap(session::CAP_COMPUTE)
    {
        return None;
    }
    let epoch = EPOCH
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_add(1))
        .ok()?
        + 1;
    let plan = Routes::parse(epoch, mask.count_ones() as usize, code.len(), data)?;
    if (0..plan.count).any(|id| plan.enabled(id)) && !session::has_cap(session::CAP_MSG) {
        return None;
    }
    let mut pages = [const { None }; MAX];
    let mut saved = [0; MAX];
    if mask != 1 {
        for id in 0..plan.count {
            let state = Page(mem::alloc_frame()?);
            let data = Page(mem::alloc_frame()?);
            let stack = Page(mem::alloc_frame()?);
            unsafe {
                (state.0 as *mut Saved).write(Saved {
                    data: data.0,
                    stack: stack.0,
                    frame: None,
                });
            }
            saved[id] = state.0;
            pages[id] = Some([state, data, stack]);
        }
    }
    let frame = Page(mem::alloc_frame()?);
    let p = frame.0 as *mut Team;
    unsafe {
        p.write(Team {
            second: false,
            saved,
            slots: [const { AtomicU8::new(u8::MAX) }; MAX],
            plan,
            mask,
            code: [0; MAX_CODE],
            data: [0; MAX_DATA],
            outcomes: [const { AtomicU8::new(0) }; MAX],
        });
        let t = &mut *p;
        t.code[..code.len()].copy_from_slice(code);
        t.data[..data.len()].copy_from_slice(data);
    }
    CURRENT.store(p, Ordering::Release);
    let started = dispatch(&TASKS);
    close();
    if !started {
        return None;
    }
    // No source root remains bound and every launcher has returned.
    let t = unsafe { &*p };
    if t.outcomes
        .iter()
        .any(|out| out.load(Ordering::Acquire) == MOVING)
    {
        unsafe { (*p).second = true };
        CURRENT.store(p, Ordering::Release);
        let resumed = dispatch(&TASKS);
        close();
        if !resumed {
            let t = unsafe { &*p };
            for out in &t.outcomes {
                let _ = out.compare_exchange(MOVING, FAILED, Ordering::AcqRel, Ordering::Acquire);
            }
        }
    }
    Some(unsafe { &*p }.report())
}
