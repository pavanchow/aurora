use crate::bundle::{self, Mode};
use crate::smp::{running_mask, tasks, users};
use crate::{println, session};

pub(super) fn help() {
    println!("  parallel spawn ...   start one signed EL0 program in the background");
    println!("  parallel status ID   read task location, progress and final result");
    println!("  parallel migrate ID CPU | parallel link ID PEER");
    println!("  parallel cancel ID | parallel reap ID");
    println!("  cap [revoke] time|msg|compute  change a session grant");
}

pub(super) fn grant(name: &str) -> u32 {
    match name {
        "time" => session::CAP_TIME,
        "msg" => session::CAP_MSG,
        "compute" => session::CAP_COMPUTE,
        _ => unreachable!(),
    }
}

fn status(id: u64, reap: bool) {
    if let Some(s) = tasks::status(id, reap) {
        println!("[task] {} id={} state={} cpu={} visited={:#x} preemptions={} moves={} result={} caps={:#x} peer={} start={} budget={} elapsed={} calls={}/{} pages={}",
            if reap { "reaped" } else { "status" }, id, s.state, s.cpu, s.visited,
            s.preemptions, s.moves, s.result, s.caps, s.peer, s.start, s.budget, s.elapsed, s.calls, s.limit, crate::smp::task_state::PAGES);
    } else {
        println!("[task] denied");
    }
}

pub(super) fn run(args: &str) {
    let mut parts = args.split_whitespace();
    let op = parts.next().unwrap_or("");
    let arg = parts.next();
    let other = parts.next();
    let extra = parts.next().is_some();
    let id = arg.and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    match op {
        "bundle" | "team" | "spawn" => {
            let mode = match op {
                "team" => Mode::Team,
                "spawn" => Mode::Task,
                _ => Mode::Parallel,
            };
            bundle::submit(args[op.len()..].trim(), mode);
        }
        "status" | "reap" if other.is_none() => status(id, op == "reap"),
        "cancel" | "migrate" | "link" => {
            let ok = !extra
                && match (op, other) {
                    ("cancel", None) => tasks::request(id, None),
                    ("migrate", Some(s)) => {
                        s.parse().is_ok_and(|cpu| tasks::request(id, Some(cpu)))
                    }
                    ("link", Some(s)) => s.parse().is_ok_and(|peer| tasks::link(id, peer)),
                    _ => false,
                };
            if ok {
                println!("[task] {} id={} accepted", op, id);
            } else {
                println!("[task] denied");
            }
        }
        "relay" | "sum" if other.is_none() && !tasks::active() => {
            let n = arg.and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
            let result = if op == "relay" {
                users::relay(n)
            } else {
                users::sum(n)
            };
            match result {
                Some(total) if op == "relay" => println!(
                    "[parallel] relay n={} result={} mask={:#x}",
                    n,
                    total,
                    running_mask()
                ),
                Some(total) => println!(
                    "[parallel] n={} sum={} mask={:#x}",
                    n,
                    total,
                    running_mask()
                ),
                None => println!("[parallel] denied"),
            }
        }
        _ => println!("[parallel] denied"),
    }
}
