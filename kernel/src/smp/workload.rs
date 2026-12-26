use super::{active, close, cpu_id, dispatch, running_mask, work, Cohort};
use crate::bundle::{MAX_CODE, MAX_DATA};
use crate::smp::MAX_CPUS;
use crate::{aspace, exceptions, mem, ptable, sched, session, syscall, zeroize};
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

core::arch::global_asm!(
    r#"
.pushsection .rodata
.balign 4
.global user_sum
user_sum:
    mov x3, x0
    mov x0, xzr
1:
    cmp x3, x1
    b.hi 2f
    add x0, x0, x3
    add x3, x3, x2
    b 1b
2:
    mov x8, #3
    svc #0
    udf #0
.global user_sum_end
user_sum_end:
.popsection
"#
);

const PENDING: u64 = u64::MAX;
const FAILED: u64 = PENDING - 1;
const FAULT: u64 = PENDING - 2;
const TIMEOUT: u64 = PENDING - 3;

struct Job {
    mask: u32,
    n: u32,
    code_len: usize,
    data_len: usize,
    code: [u8; MAX_CODE],
    data: [u8; MAX_DATA],
    replies: [AtomicU64; MAX_CPUS],
}
const _: () = assert!(size_of::<Job>() <= ptable::PAGE_SIZE);

static CURRENT: AtomicPtr<Job> = AtomicPtr::new(core::ptr::null_mut());

pub(super) fn forget() {
    CURRENT.store(core::ptr::null_mut(), Ordering::Release);
}

fn with_job<R>(f: impl FnOnce(&Job) -> R) -> R {
    // CPU 0 retains the frame until every launch returns or all peers park for wipe.
    let ptr = CURRENT.load(Ordering::Acquire);
    assert!(!ptr.is_null());
    f(unsafe { &*ptr })
}

impl Job {
    fn reply(&self, value: u64) {
        assert_eq!(
            self.replies[cpu_id()].swap(value, Ordering::Release),
            PENDING
        );
    }

    fn spawn(&self) -> Option<usize> {
        let cpu = cpu_id();
        let args = if self.n == 0 {
            [aspace::data_va(), self.data_len, cpu]
        } else {
            let (first, step) = work::stripe(self.mask, cpu);
            [first, self.n as usize, step]
        };
        let aid = aspace::create()?;
        let result = exceptions::without_irqs(|| {
            if !aspace::write_code_bytes(aid, &self.code[..self.code_len])
                || !aspace::write_data(aid, &self.data[..self.data_len])
                || !aspace::activate(aid)
            {
                return None;
            }
            aspace::sync_code_icache();
            aspace::deactivate();
            sched::spawn_user_with_caps(
                aid,
                aspace::code_va(),
                aspace::stack_top_va(),
                args[0],
                args[1],
                args[2],
                0,
            )
        });
        if result.is_none() {
            assert!(aspace::destroy(aid));
        }
        result
    }

    fn launch(&self) {
        assert_eq!(sched::task_count(), 1);
        let frequency: u64;
        unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) frequency) };
        let start = counter();
        let Some(id) = self.spawn() else {
            self.reply(FAILED);
            return;
        };
        while sched::task_count() > 1 {
            if counter().wrapping_sub(start) >= frequency {
                if sched::kill_task(id) {
                    self.reply(TIMEOUT);
                }
                break;
            }
            syscall::sys_yield();
        }
        assert_eq!(sched::task_count(), 1);
        assert_eq!(aspace::active_range(), (0, 0));
    }

    fn report(&self) -> Report {
        let mut r = Report::default();
        for (cpu, slot) in self.replies.iter().enumerate() {
            let bit = 1 << cpu;
            let value = slot.load(Ordering::Acquire);
            if self.mask & bit == 0 {
                assert_eq!(value, PENDING);
                continue;
            }
            match value {
                PENDING => panic!("missing worker reply"),
                FAILED => r.failed |= bit,
                FAULT => r.fault |= bit,
                TIMEOUT => r.timeout |= bit,
                _ => {
                    r.ok |= bit;
                    r.total += value;
                }
            }
        }
        r
    }
}

fn counter() -> u64 {
    let count: u64;
    unsafe { core::arch::asm!("mrs {}, cntpct_el0", out(reg) count) };
    count
}

fn exit(code: u64) {
    with_job(|job| {
        let expected = if job.n == 0 {
            0
        } else {
            work::subtotal(job.n, job.mask, cpu_id())
        };
        job.reply(if code == expected { code } else { FAILED });
    });
}

static WORKERS: Cohort = Cohort {
    launch: || with_job(Job::launch),
    exit,
    fault: |_, _| with_job(|job| job.reply(FAULT)),
};

#[derive(Default)]
pub struct Report {
    pub ok: u32,
    pub failed: u32,
    pub fault: u32,
    pub timeout: u32,
    total: u64,
}

fn run(mask: u32, n: u32, code: &[u8], data: &[u8]) -> Option<Report> {
    if cpu_id() != 0
        || active()
        || mask != running_mask()
        || !session::has_cap(session::CAP_COMPUTE)
        || code.is_empty()
        || code.len() > MAX_CODE
        || data.len() > MAX_DATA
    {
        return None;
    }
    let addr = mem::alloc_frame()?;
    let ptr = addr as *mut Job;
    // Staging and replies share the frame pool's normal and forced wipe coverage.
    unsafe {
        ptr.write(Job {
            mask,
            n,
            code_len: code.len(),
            data_len: data.len(),
            code: [0; MAX_CODE],
            data: [0; MAX_DATA],
            replies: [const { AtomicU64::new(PENDING) }; MAX_CPUS],
        });
        let job = &mut *ptr;
        job.code[..code.len()].copy_from_slice(code);
        job.data[..data.len()].copy_from_slice(data);
    }
    CURRENT.store(ptr, Ordering::Release);
    let result = dispatch(&WORKERS).then(|| with_job(Job::report));
    close();
    unsafe {
        zeroize::bytes(core::slice::from_raw_parts_mut(
            addr as *mut u8,
            ptable::PAGE_SIZE,
        ))
    };
    mem::free_frame(addr);
    result
}

pub fn sum(n: u32) -> Option<u64> {
    if !(1..=work::MAX_N).contains(&n) {
        return None;
    }
    extern "C" {
        static user_sum: u8;
        static user_sum_end: u8;
    }
    let start = core::ptr::addr_of!(user_sum);
    let len = core::ptr::addr_of!(user_sum_end) as usize - start as usize;
    let code = unsafe { core::slice::from_raw_parts(start, len) };
    let mask = running_mask();
    let report = run(mask, n, code, &[])?;
    (report.ok == mask).then_some(report.total)
}

pub fn bundle(input: crate::bundle::VerifiedParallel<'_>) -> Option<Report> {
    if input.is_team() {
        return super::team::run(input);
    }
    let (mask, code, data, _) = input.into_parts();
    run(mask, 0, code, data)
}
