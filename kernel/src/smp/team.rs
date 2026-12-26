//! CPU-local schedulers share only a signed plan and atomic channels.
use super::routes::{Routes, DENIED, MAX};
use super::{active, close, cohort, cpu_id, dispatch, running_mask, work, Cohort};
use crate::bundle::{VerifiedParallel, MAX_CODE, MAX_DATA};
use crate::{aspace, exceptions, mem, ptable, runqueue, sched, session, syscall, zeroize};
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU8, Ordering};
const OK: u8 = 1;
const FAILED: u8 = 2;
const FAULT: u8 = 3;
const TIMEOUT: u8 = 4;
struct Team {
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
impl Team {
    fn first(&self) -> usize {
        (work::stripe(self.mask, cpu_id()).0 - 1) * self.plan.width
    }
    fn caller(&self) -> usize {
        let slot = runqueue::local_slot(cpu_id(), sched::current_id()).unwrap();
        assert!((1..=self.plan.width).contains(&slot));
        self.first() + slot - 1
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
        exceptions::without_irqs(|| {
            for i in 0..self.plan.width {
                let Some(task) = self.spawn(first + i) else {
                    for missing in i..self.plan.width {
                        self.finish(first + missing, FAILED);
                    }
                    break;
                };
                assert_eq!(task, runqueue::task_id(cpu, i + 1));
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
                    for i in 0..self.plan.width {
                        if sched::kill_task(runqueue::task_id(cpu, i + 1)) {
                            self.finish(first + i, TIMEOUT);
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
    let frame = mem::alloc_frame()?;
    let p = frame as *mut Team;
    unsafe {
        p.write(Team {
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
    let result = dispatch(&TASKS).then(|| with_team(Team::report));
    close();
    unsafe { zeroize::bytes(core::slice::from_raw_parts_mut(p.cast(), ptable::PAGE_SIZE)) };
    mem::free_frame(frame);
    result
}
