//! Independent signed tasks. A CPU can touch a saved user frame only after taking its owner.
use super::task_state::{
    index, token, Endpoint, Launch, Owner, View, BUSY, DENIED, HEADER, MAX, MAX_EPOCH,
};
use super::{cpu_id, running_mask, service_state::Mailbox, services, users};
use crate::aspace::mobile;
use crate::exceptions::TrapFrame;
use crate::{aspace, exceptions, mem, mmu, ptable, sched, session, syscall, timer, zeroize};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, Ordering};

static EPOCH: AtomicU32 = AtomicU32::new(0);
static OWNERS: [Owner; MAX] = [const { Owner::new() }; MAX];
type Table = [Task; MAX];
static TABLE: AtomicPtr<Table> = AtomicPtr::new(core::ptr::null_mut());
const _: () = assert!(size_of::<Table>() <= ptable::PAGE_SIZE);

const EXITED: u32 = 1;
const FAULT: u32 = 2;
const TIMEOUT: u32 = 3;
const CANCELLED: u32 = 4;
const EXHAUSTED: u32 = 5;

struct Task {
    frame: UnsafeCell<TrapFrame>,
    endpoint: Endpoint,
    services: Mailbox,
    start: AtomicU64,
    budget: AtomicU64,
    elapsed: AtomicU64,
    calls: AtomicU32,
    limit: AtomicU32,
    caps: AtomicU32,
    visited: AtomicU32,
    ticks: AtomicU32,
    moves: AtomicU32,
    outcome: AtomicU32,
    result: AtomicU64,
}

impl Task {
    const fn new() -> Self {
        Self {
            frame: UnsafeCell::new(TrapFrame {
                x: [0; 31],
                elr: 0,
                spsr: 0,
                sp_el0: 0,
                tpidr_el0: 0,
                padding: 0,
            }),
            endpoint: Endpoint::new(),
            services: Mailbox::new(),
            start: AtomicU64::new(0),
            budget: AtomicU64::new(0),
            elapsed: AtomicU64::new(0),
            calls: AtomicU32::new(0),
            limit: AtomicU32::new(0),
            caps: AtomicU32::new(0),
            visited: AtomicU32::new(0),
            ticks: AtomicU32::new(0),
            moves: AtomicU32::new(0),
            outcome: AtomicU32::new(0),
            result: AtomicU64::new(0),
        }
    }

    fn elapsed(&self) -> u64 {
        timer::counter().wrapping_sub(self.start.load(Ordering::Relaxed))
    }

    fn expired(&self) -> bool {
        self.elapsed() >= self.budget.load(Ordering::Relaxed)
    }

    fn charge(&self) -> Option<u32> {
        if self.expired() {
            return Some(TIMEOUT);
        }
        let calls = self.calls.load(Ordering::Relaxed);
        if calls >= self.limit.load(Ordering::Relaxed) {
            return Some(EXHAUSTED);
        }
        // The sole owner publishes the count with the frame on migration.
        self.calls.store(calls + 1, Ordering::Relaxed);
        None
    }

    fn clear_frame(&self) {
        unsafe {
            zeroize::bytes(core::slice::from_raw_parts_mut(
                self.frame.get().cast(),
                size_of::<TrapFrame>(),
            ));
        }
    }

    fn stage(&self, launch: &Launch, id: u64, len: usize) {
        let mut x = [0; 31];
        x[..4].copy_from_slice(&[aspace::data_va() as u64, len as u64, id, launch.cpu as u64]);
        unsafe {
            self.frame.get().write(TrapFrame {
                x,
                elr: aspace::code_va() as u64,
                spsr: 0,
                sp_el0: aspace::stack_top_va() as u64,
                tpidr_el0: 0,
                padding: 0,
            });
        }
        self.endpoint.open(id);
        self.services.open(id, services::grants(launch.caps));
        self.limit.store(launch.calls, Ordering::Relaxed);
        self.caps.store(launch.caps, Ordering::Relaxed);
        self.budget.store(
            timer::read_cntfrq() * u64::from(launch.ticks) / timer::TICK_HZ,
            Ordering::Relaxed,
        );
        self.start.store(timer::counter(), Ordering::Relaxed);
    }

    fn clear(&self) {
        self.endpoint.close();
        self.endpoint.bind(0);
        self.services.clear();
        self.start.store(0, Ordering::Relaxed);
        self.budget.store(0, Ordering::Relaxed);
        self.elapsed.store(0, Ordering::Relaxed);
        self.calls.store(0, Ordering::Relaxed);
        self.limit.store(0, Ordering::Relaxed);
        self.caps.store(0, Ordering::Relaxed);
        self.visited.store(0, Ordering::Relaxed);
        self.ticks.store(0, Ordering::Relaxed);
        self.moves.store(0, Ordering::Relaxed);
        self.outcome.store(0, Ordering::Relaxed);
        self.result.store(0, Ordering::Relaxed);
    }
}

// Only a claimed task or the serial control owner may borrow the table. Publish after the last borrow.
fn with<R>(f: impl FnOnce(&Table) -> R) -> R {
    let table = TABLE.load(Ordering::Acquire);
    assert!(!table.is_null());
    f(unsafe { &*table })
}

pub fn active() -> bool {
    !TABLE.load(Ordering::Acquire).is_null()
}

fn release_if_empty() {
    if OWNERS.iter().all(|owner| owner.view().id() == 0) {
        let table = TABLE.swap(core::ptr::null_mut(), Ordering::AcqRel);
        unsafe {
            zeroize::bytes(core::slice::from_raw_parts_mut(
                table.cast(),
                ptable::PAGE_SIZE,
            ));
        }
        mem::free_frame(table as usize);
    }
}

// The wipe owns the table page and all user frames after peers have acknowledged stop.
pub(super) fn forget() {
    for owner in &OWNERS {
        owner.forget();
    }
    TABLE.store(core::ptr::null_mut(), Ordering::Release);
}

pub fn spawn(image: crate::bundle::VerifiedTask<'_>) -> Option<u64> {
    let (mask, code, data) = image.into_parts();
    if cpu_id() != 0
        || users::active()
        || mask != running_mask()
        || !session::has_cap(session::CAP_COMPUTE)
    {
        return None;
    }
    let launch = Launch::parse(data, mask, session::task_caps())?;
    let i = OWNERS.iter().position(|owner| owner.view().id() == 0)?;
    let epoch = EPOCH
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
            (v < MAX_EPOCH).then_some(v + 1)
        })
        .ok()?
        + 1;
    let id = token(epoch, i);
    if !active() {
        let table = mem::alloc_frame()? as *mut Table;
        unsafe { table.write([const { Task::new() }; MAX]) };
        TABLE.store(table, Ordering::Release);
    }
    let payload = &data[HEADER..];
    if !exceptions::without_irqs(|| mobile::stage(i, code, payload)) {
        release_if_empty();
        return None;
    }
    with(|tasks| tasks[i].stage(&launch, id, payload.len()));
    OWNERS[i].publish(id, launch.cpu);
    Some(id)
}

pub fn request(id: u64, target: Option<usize>) -> bool {
    let Some(i) = index(id) else { return false };
    if target.is_some() {
        return OWNERS[i].request(id, running_mask(), target);
    }
    cpu_id() == 0
        && exceptions::without_irqs(|| {
            if !OWNERS[i].request(id, running_mask(), None) {
                return false;
            }
            with(|tasks| tasks[i].services.revoke([true; 2]));
            true
        })
}

pub(crate) fn revoke_services(caps: u32) {
    if cpu_id() == 0 && active() {
        with(|tasks| {
            for task in tasks {
                task.services.revoke(services::grants(caps));
            }
        });
    }
}

pub fn link(a: u64, b: u64) -> bool {
    let (Some(i), Some(j)) = (index(a), index(b)) else {
        return false;
    };
    if cpu_id() != 0 || i == j || !active() || session::task_caps() & session::CAP_MSG == 0 {
        return false;
    }
    with(|tasks| {
        let available = |slot: usize, id| {
            let state = OWNERS[slot].view();
            state.id() == id
                && state.live()
                && tasks[slot].caps.load(Ordering::Acquire) & session::CAP_MSG != 0
                && tasks[slot].endpoint.peer() == 0
        };
        if !available(i, a) || !available(j, b) {
            return false;
        }
        tasks[i].endpoint.bind(b);
        tasks[j].endpoint.bind(a);
        true
    })
}

pub struct Status {
    pub state: &'static str,
    pub cpu: usize,
    pub visited: u32,
    pub preemptions: u32,
    pub moves: u32,
    pub result: u64,
    pub caps: u32,
    pub peer: u64,
    pub start: u64,
    pub budget: u64,
    pub elapsed: u64,
    pub calls: u32,
    pub limit: u32,
}

pub fn status(id: u64, reap: bool) -> Option<Status> {
    let i = index(id)?;
    let owner = OWNERS[i].view();
    if cpu_id() != 0 || owner.id() != id || (reap && !owner.ended()) {
        return None;
    }
    let status = with(|tasks| {
        let task = &tasks[i];
        let state = if owner.ended() {
            match task.outcome.load(Ordering::Acquire) {
                EXITED => "exited",
                FAULT => "fault",
                TIMEOUT => "timeout",
                CANCELLED => "cancelled",
                EXHAUSTED => "exhausted",
                _ => panic!("missing task outcome"),
            }
        } else {
            owner.phase()
        };
        Status {
            state,
            cpu: owner.cpu(),
            visited: task.visited.load(Ordering::Acquire),
            preemptions: task.ticks.load(Ordering::Acquire),
            moves: task.moves.load(Ordering::Acquire),
            result: if owner.ended() {
                task.result.load(Ordering::Acquire)
            } else {
                0
            },
            caps: task.caps.load(Ordering::Acquire),
            peer: task.endpoint.peer(),
            start: task.start.load(Ordering::Acquire),
            budget: task.budget.load(Ordering::Acquire),
            elapsed: if owner.ended() {
                task.elapsed.load(Ordering::Acquire)
            } else {
                task.elapsed()
            },
            calls: task.calls.load(Ordering::Acquire),
            limit: task.limit.load(Ordering::Acquire),
        }
    });
    if reap {
        mobile::reap(i);
        with(|tasks| tasks[i].clear());
        OWNERS[i].forget();
        release_if_empty();
    }
    Some(status)
}

fn retire(i: usize, space: usize, owner: View, outcome: u32, result: u64) {
    with(|tasks| tasks[i].services.clear());
    mobile::release(space, true);
    with(|tasks| {
        let task = &tasks[i];
        task.endpoint.close();
        task.clear_frame();
        task.result.store(result, Ordering::Relaxed);
        task.outcome.store(outcome, Ordering::Relaxed);
        task.elapsed.store(task.elapsed(), Ordering::Relaxed);
    });
    OWNERS[i].finish(owner);
}

// Only the local timer adds runnable TCBs. The outgoing stack cannot be recycled until a later IRQ.
pub fn admit() {
    if !active() {
        return;
    }
    let cpu = cpu_id();
    if cpu != 0 && super::ADMISSION.stopping() {
        return;
    }
    if cpu == 0 {
        with(|tasks| {
            for task in tasks {
                services::issue(&task.services);
            }
        });
    }
    for (i, owner) in OWNERS.iter().enumerate() {
        let Some(held) = owner.take(cpu) else {
            continue;
        };
        let space = mobile::claim(i);
        if held.cancelled() || with(|tasks| tasks[i].expired()) {
            let detached = owner.detach(cpu);
            let outcome = if detached.cancelled() {
                CANCELLED
            } else {
                TIMEOUT
            };
            retire(i, space, detached, outcome, 0);
            continue;
        }
        mmu::invalidate_local_icache();
        with(|tasks| {
            let task = &tasks[i];
            let frame = unsafe { task.frame.get().read() };
            sched::install_mobile(space, task.caps.load(Ordering::Relaxed), frame);
            task.clear_frame();
            task.visited.fetch_or(1 << cpu, Ordering::Relaxed);
        });
    }
}

fn leave(i: usize, sp: usize, outcome: u32, result: u64) -> usize {
    let owner = OWNERS[i].detach(cpu_id());
    let space = sched::current_aspace();
    assert_eq!(mobile::slot(space), Some(i));
    let next = sched::exit_current(sp).0;
    if owner.cancelled() {
        retire(i, space, owner, CANCELLED, 0);
    } else if outcome != 0 {
        retire(i, space, owner, outcome, result);
    } else {
        assert_ne!(owner.cpu(), owner.target());
        with(|tasks| {
            let task = &tasks[i];
            unsafe { task.frame.get().write(*(sp as *const TrapFrame)) };
            task.moves.fetch_add(1, Ordering::Relaxed);
        });
        mobile::release(space, false);
        OWNERS[i].publish(owner.id(), owner.target());
    }
    next
}

fn reschedule(i: usize, sp: usize, tick: bool) -> usize {
    let owner = OWNERS[i].view();
    let expired = with(|tasks| {
        if tick {
            tasks[i].ticks.fetch_add(1, Ordering::Relaxed);
        }
        tasks[i].expired()
    });
    if expired || owner.cancelled() || owner.target() != cpu_id() {
        return leave(i, sp, if expired { TIMEOUT } else { 0 }, 0);
    }
    sched::switch(sp)
}

pub fn preempt(i: usize, sp: usize) -> usize {
    reschedule(i, sp, true)
}

pub fn fault(i: usize, sp: usize, ec: u64) -> usize {
    leave(i, sp, FAULT, ec)
}

const SEND: u64 = 11;
const RECEIVE: u64 = 12;
const MIGRATE: u64 = 13;
const CPU: u64 = 14;
const PEER: u64 = 15;

fn message(i: usize, id: u64, num: u64, peer: u64, word: u64) -> u64 {
    with(|tasks| {
        let endpoint = &tasks[i].endpoint;
        if num == PEER {
            let other = endpoint.peer();
            let Some(dest) = index(other) else {
                return BUSY;
            };
            let state = OWNERS[dest].view();
            // A link is usable only after both endpoint stores have become visible.
            return if state.id() == other && state.live() && tasks[dest].endpoint.peer() != id {
                BUSY
            } else {
                other
            };
        }
        if num == RECEIVE {
            return endpoint.receive(id, peer);
        }
        let Some(dest) = index(peer) else {
            return DENIED;
        };
        endpoint.send(id, &tasks[dest].endpoint, peer, word)
    })
}

pub fn dispatch(i: usize, sp: usize) -> usize {
    if let Some(reason) = with(|tasks| tasks[i].charge()) {
        return leave(i, sp, reason, 0);
    }
    let frame = unsafe { &mut *(sp as *mut TrapFrame) };
    let num = frame.x[8];
    let owner = OWNERS[i].view();
    let id = owner.id();
    let caps = sched::current_caps() & session::task_caps();
    frame.x[0] = match num {
        syscall::SYS_YIELD => return reschedule(i, sp, false),
        syscall::SYS_EXIT => return leave(i, sp, EXITED, frame.x[0]),
        syscall::SYS_GETTIME if caps & session::CAP_TIME != 0 => timer::ticks(),
        SEND | RECEIVE | PEER if caps & session::CAP_MSG != 0 => {
            message(i, id, num, frame.x[0], frame.x[1])
        }
        MIGRATE if request(id, Some(frame.x[0] as usize)) => return reschedule(i, sp, false),
        CPU => cpu_id() as u64,
        services::CLOCK..=services::CANCEL if owner.live() => with(|tasks| {
            tasks[i]
                .services
                .call(id, services::grants(caps), num, frame.x[0])
        }),
        _ => DENIED,
    };
    sp
}
