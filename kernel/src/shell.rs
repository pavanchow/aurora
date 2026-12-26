//! A small interactive shell over the UART. Reads a line, parses it, and runs a
//! built-in command. The line editor supports insert-anywhere editing, left and
//! right cursor movement, delete, and an up/down command history. The same
//! `exec` dispatcher is driven both by the live interactive loop and by the
//! scripted boot demo, so the commands are exercised either way.

use alloc::string::String;

use crate::history::History;
use crate::runqueue::{State, MAX_TASKS};
use crate::sync::SpinLock;
use crate::{mem, persistence, print, println, sched, session, syscall, timer, wipe};

mod editor;
mod vault;

use editor::{read_line, PROMPT};

/// The live shell history belongs to the kernel, not to the stack, so every
/// wipe can scrub it and history entries never live on the heap.
static HISTORY: SpinLock<History> = SpinLock::new(History::new());

/// Scrub and forget all retained shell commands. Called by the normal wipe.
pub fn scrub_history() {
    HISTORY.lock().clear_scrubbed();
}

/// Lock-free variant for the fault/panic kill switch. The machine halts after
/// this, so bypassing a possibly-held history lock is safe and necessary.
pub unsafe fn scrub_history_forced() {
    HISTORY.force_access().clear_scrubbed();
}

/// Count raw bytes in the static history backing store.
pub fn history_count(needle: &[u8]) -> u64 {
    HISTORY.lock().count_bytes(needle)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decode a small hex needle into a caller-owned buffer.
fn decode_hex(s: &str, out: &mut [u8]) -> Option<usize> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) || b.len() / 2 > out.len() {
        return None;
    }
    for (i, pair) in b.as_chunks::<2>().0.iter().enumerate() {
        out[i] = (hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?;
    }
    Some(b.len() / 2)
}


fn state_name(s: State) -> &'static str {
    match s {
        State::Unused => "unused",
        State::Ready => "ready",
        State::Running => "running",
        State::Blocked => "blocked",
        State::Exited => "exited",
    }
}

/// Accept `host` or `host:port` for a broker grant. IPv6 literals are not part
/// of Aurora's URL parser yet, so a second colon is a syntax error.
fn split_host_port(s: &str) -> Option<(&str, u16)> {
    let mut colon = s.match_indices(':');
    let first = colon.next();
    if colon.next().is_some() {
        return None;
    }
    match first {
        Some((i, _)) => {
            let host = &s[..i];
            let port = s.get(i + 1..)?.parse::<u16>().ok()?;
            if host.is_empty() || port == 0 {
                None
            } else {
                Some((host, port))
            }
        }
        None => Some((s, 443)),
    }
}

/// Run one command line. Returns false if the shell should exit.
pub fn exec(line: &str) -> bool {
    let line = line.trim();
    if line.is_empty() {
        return true;
    }
    let mut parts = line.split_whitespace();
    let cmd = parts.next().unwrap_or("");
    match cmd {
        "help" => {
            println!("aurora shell commands:");
            println!("  help                 this message");
            println!("  ps                   list tasks and states");
            println!("  uptime               time since boot");
            println!("  mem                  heap and physical frame usage");
            println!("  echo <text>          print text back");
            println!("  parallel bundle ...  run a signed, CPU-mask-bound EL0 payload");
            println!("  parallel team ...    run signed private EL0 tasks with directed channels");
            println!("  parallel relay N     hand off a suspended EL0 job between CPUs");
            println!("  parallel sum N       sum 1..N across pinned user tasks (1..65535)");
            println!("  session start        start an ephemeral agent session");
            println!("  run <task> [arg]     run an agent task (hello|sum [n]|vault-demo|caps)");
            println!("  compute <expr>       run a Kindling program (needs CAP_COMPUTE)");
            println!("  compute              then lines, end with '.'  (multi-line program)");
            println!("  vault put <k>        store a secret (reads value without echo)");
            println!("  vault get <k>        decrypt and show a secret");
            println!("  vault list           list stored secret names");
            println!("  vault grant <k> <host[:port]> [path [max-bytes]]  bind a secret to a destination/path and optional response cap");
            println!("  vault revoke <k>     revoke that secret-use grant");
            println!("  cap net              grant the revocable network capability");
            println!("  cap net host <host[:port]>  grant host-scoped network access to one destination");
            println!("  cap revoke net       revoke the network capability");
            println!("  net <msg>            round-trip a message over CAP_NET (needs CAP_NET)");
            println!("  fetch [-k] <url>     HTTP/1.1 GET over http:// or TLS 1.3 https:// (needs CAP_NET)");
            println!("  fetch --pair <url> <url>  two concurrent HTTP GETs (both require grants)");
            println!("  post <url> <body>    HTTP/1.1 POST with a bounded text body (needs CAP_NET)");
            println!("  send <M> <url> [body] HTTP GET/POST/PUT/DELETE with bounded body (needs CAP_NET)");
            println!(
                "  fetch-with <key> <https-url>  use a granted vault secret without printing it"
            );
            println!(
                "  tlsinfo [-k] <host>  TLS 1.3 handshake, show group/suite/cert (needs CAP_NET)"
            );
            println!("  resolve <name> [ns [port]] live DNS A-record lookup (needs CAP_NET)");
            println!("  netamnesia [-k] <url> prove fetched bytes (incl. TLS plaintext) do not survive a wipe");
            println!("  el0test              run an EL0 user task that must fault on kernel RAM");
            println!(
                "  residue <hex>        scan all wipe-managed memory for raw bytes (verification)"
            );
            println!("  wipe                 scrub all session RAM now (kill switch)");
            println!("  panic                trigger a kernel panic (wipes on the way down)");
            println!(
                "  faulttest            trigger a fatal EL1 fault; proves it wipes before halt"
            );
            println!("  exit                 wipe and shut down the machine");
        }
        "ps" => {
            println!("  ID  STATE");
            for id in 0..MAX_TASKS {
                let st = sched::state_of(id);
                if st != State::Unused {
                    let marker = if id == sched::current_id() { "*" } else { " " };
                    println!("  {}{:<2} {}", marker, id, state_name(st));
                }
            }
            println!(
                "  ({} tasks, {} runnable)",
                sched::task_count(),
                sched::runnable_count()
            );
            println!(
                "  session: id={} active={}",
                session::current_id(),
                session::is_active()
            );
        }
        "uptime" => {
            println!(
                "  up {} ms  ({} timer ticks at {} Hz)",
                timer::uptime_ms(),
                timer::ticks(),
                timer::TICK_HZ
            );
        }
        "mem" => {
            println!(
                "  heap:   {} / {} bytes used  ({} free)",
                mem::heap_used(),
                mem::heap_total(),
                mem::heap_free()
            );
            println!(
                "  frames: {} / {} free (4 KiB each)",
                mem::frames_free(),
                mem::frames_total()
            );
            println!(
                "  durable writes: {} (RAM-only, {} attempt(s) refused)",
                persistence::durable_writes(),
                persistence::refused_attempts()
            );
        }
        "echo" => {
            let rest = line.strip_prefix("echo").unwrap_or("").trim_start();
            println!("{}", rest);
        }
        "parallel" => match (parts.next(), parts.next(), parts.next()) {
            (Some(mode @ ("bundle" | "team")), _, _) => {
                crate::bundle::shell_parallel(line[cmd.len()..].trim_start()[mode.len()..].trim(), mode == "team");
            }
            (Some("relay"), Some(arg), None) => {
                let n = arg.parse::<u32>().unwrap_or(0);
                match crate::smp::users::relay(n) {
                    Some(total) => println!(
                        "[parallel] relay n={} result={} mask={:#x}", n, total, crate::smp::running_mask()
                    ),
                    None => println!("[parallel] denied"),
                }
            }
            (Some("sum"), Some(arg), None) => {
                let n = arg.parse::<u32>().unwrap_or(0);
                match crate::smp::users::sum(n) {
                    Some(total) => println!(
                        "[parallel] n={} sum={} mask={:#x}", n, total, crate::smp::running_mask()
                    ),
                    None => println!("[parallel] denied"),
                }
            }
            _ => println!("[parallel] denied"),
        },
        "session" => match parts.next() {
            Some("start") if session::is_active() => wipe::handoff(wipe::Next::Replace),
            Some("start") => {
                syscall::sys_session_start();
            }
            _ => println!("usage: session start"),
        },
        "run" => {
            let rest = line.strip_prefix("run").unwrap_or("").trim();
            if rest.is_empty() {
                println!("usage: run <hello|sum [n]|vault-demo|caps>");
            } else {
                syscall::sys_run_task(rest);
            }
        }
        "compute" => {
            let rest = line.strip_prefix("compute").unwrap_or("").trim();
            if rest.is_empty() {
                println!("usage: compute <expr>   (or bare 'compute' then lines, end with '.')");
            } else {
                syscall::sys_compute(rest);
            }
        }
        "vault" => vault::run(line, &mut parts),
        "cap" => match parts.next() {
            Some("net") => {
                let sub = parts.next();
                if sub.is_none() {
                    syscall::sys_request_cap(session::CAP_NET);
                } else if sub == Some("host") {
                    match (parts.next(), parts.next()) {
                        (Some(spec), None) => {
                            if let Some((host, port)) = split_host_port(spec) {
                                if session::grant_net_host(host, port) {
                                    println!("[netcap] granted network access to {}:{}", host, port);
                                } else {
                                    println!("[netcap] grant failed: invalid host or table full");
                                }
                            } else {
                                println!("usage: cap net host <host[:port]>");
                            }
                        }
                        _ => println!("usage: cap net host <host[:port]>"),
                    }
                } else {
                    println!("usage: cap net [host <host[:port]>]");
                }
            }
            Some("vault") => {
                syscall::sys_request_cap(session::CAP_VAULT);
            }
            Some("revoke") => match parts.next() {
                Some("net") => {
                    session::revoke_capability(session::CAP_NET);
                }
                _ => println!("usage: cap revoke net"),
            },
            _ => println!("usage: cap <net|vault|revoke net>"),
        },
        "net" => {
            let rest = line.strip_prefix("net").unwrap_or("").trim();
            let msg = if rest.is_empty() {
                "aurora-agent-task"
            } else {
                rest
            };
            crate::net::shell_roundtrip(msg);
        }
        "send" => {
            let rest = line.strip_prefix("send").unwrap_or("").trim();
            if rest.is_empty() {
                println!("usage: send <GET|POST|PUT|DELETE> <http(s)-url> [body]");
            } else {
                crate::net::shell_send(rest);
            }
        }
        "post" => {
            let rest = line.strip_prefix("post").unwrap_or("").trim();
            if rest.is_empty() {
                println!("usage: post <http(s)-url> <body>");
            } else {
                crate::net::shell_post(rest);
            }
        }
        "fetch" => {
            let rest = line.strip_prefix("fetch").unwrap_or("").trim();
            if rest.is_empty() {
                println!("usage: fetch [-k] [-L] http://host[:port]/path");
            } else {
                crate::net::shell_fetch(rest);
            }
        }
        "bundle" => {
            let rest = line.strip_prefix("bundle").unwrap_or("").trim();
            if rest.is_empty() {
                println!("usage: bundle <not-before-unix> <not-after-unix> <64-byte-signature-hex> <code-hex> [data-hex|-]");
            } else {
                crate::bundle::shell_run(rest);
            }
        }
        "fetch-with" => {
            let rest = line.strip_prefix("fetch-with").unwrap_or("").trim();
            if rest.is_empty() {
                println!("usage: fetch-with <vault-key> <https-url>");
            } else {
                crate::net::shell_brokered_fetch(rest);
            }
        }
        "tlsinfo" => {
            let rest = line.strip_prefix("tlsinfo").unwrap_or("").trim();
            if rest.is_empty() {
                println!("usage: tlsinfo [-k] <https://host[:port]/path | host>");
            } else {
                crate::net::shell_tlsinfo(rest);
            }
        }
        "resolve" => {
            let rest = line.strip_prefix("resolve").unwrap_or("").trim();
            if rest.is_empty() {
                println!("usage: resolve <name> [nameserver-ip] [port]");
            } else {
                crate::net::shell_resolve(rest);
            }
        }
        "netamnesia" => {
            let rest = line.strip_prefix("netamnesia").unwrap_or("").trim();
            if rest.is_empty() {
                println!("usage: netamnesia http://host[:port]/path");
            } else {
                crate::net::shell_netamnesia(rest);
            }
        }
        "el0test" => {
            crate::isolation::run_el0_probe();
        }
        "residue" if crate::smp::running_mask() != 1 => {
            println!("[residue] unavailable while peer stacks are live");
        }
        "residue" => {
            let rest = line.strip_prefix("residue").unwrap_or("").trim();
            let mut needle = [0u8; 64];
            match decode_hex(rest, &mut needle) {
                Some(n) if n >= 4 => {
                    let r = crate::amnesia::scan_all(&needle[..n]);
                    println!(
                        "[residue] vault={} frames={} netbuf={} heap={} stack={} wipe_stack={} estack={} task_stacks={} history={} total={}",
                        r.vault,
                        r.frames,
                        r.netbuf,
                        r.heap,
                        r.stack,
                        r.wipe_stack,
                        r.estack,
                        r.task_stacks,
                        r.history,
                        r.total()
                    );
                    crate::zeroize::bytes(&mut needle);
                }
                _ => println!("usage: residue <hex-bytes, at least 4 bytes>"),
            }
        }
        "wipe" => wipe::handoff(wipe::Next::Shell),
        "panic" => {
            panic!("wipe kill switch: operator requested panic from shell");
        }
        "faulttest" => {
            // Fault-injection proof: plant a known secret, then deliberately
            // touch the unmapped stack guard page to raise a fatal EL1 data abort.
            // The fatal-exception handler must scrub session RAM and report the
            // planted sentinel gone before it halts. This never returns.
            println!("[faulttest] planting sentinel, then forcing a fatal EL1 data abort on the guard page");
            crate::amnesia::plant_fault_sentinel();
            println!(
                "[faulttest] sentinel present {} time(s) pre-fault",
                crate::amnesia::fault_sentinel_count()
            );
            let (guard, _) = mem::guard_page_range();
            unsafe { core::ptr::write_volatile(guard as *mut u64, 0xDEAD_BEEF) };
            println!("[faulttest] unreachable: guard page did not fault");
        }
        "exit" => {
            return false;
        }
        other => {
            println!("unknown command: {} (try 'help')", other);
        }
    }
    true
}

/// Interactive read-eval-print loop over the UART. Exits on the `exit` command.
pub fn run() -> ! {
    // The diagnostic bootlog window is not part of the wiped session memory.
    // Stop mirroring before any console input can echo a vault command or its
    // decrypted output; boot-time diagnostics remain available.
    #[cfg(feature = "raspi4-bootlog")]
    crate::bootlog::disable();
    loop {
        print!("{}", PROMPT);
        let line = {
            let history = HISTORY.lock();
            read_line(&history)
        };
        // Never keep a typed vault secret in the recallable command history.
        // (It is still on the host operator's terminal, which is outside the
        // machine's wipe boundary.) Other commands are recorded normally.
        if crate::history::is_vault_put_inline(&line) {
            HISTORY.lock().remember("vault put <redacted>");
        } else {
            HISTORY.lock().remember(&line);
        }
        let generation = wipe::generation();

        if line.trim() == "compute" {
            // Multi-line program entry: accumulate until a lone '.' line.
            println!("[compute] enter program, end with a single '.' on its own line");
            let mut program = String::new();
            let mut overflow = false;
            loop {
                print!("... ");
                let l = {
                    let history = HISTORY.lock();
                    read_line(&history)
                };
                if l.trim() == "." {
                    break;
                }
                // Stop appending once the program would exceed the total-size cap,
                // but keep draining lines until the '.' so the input never piles up
                // unbounded in RAM. The oversized program is then reported cleanly.
                if !overflow && program.len() + l.len() + 1 > session::MAX_COMPUTE_BYTES {
                    overflow = true;
                }
                if !overflow {
                    program.push_str(&l);
                    program.push('\n');
                }
            }
            if overflow {
                println!(
                    "[compute] error: program too large (over {} bytes)",
                    session::MAX_COMPUTE_BYTES
                );
            } else {
                syscall::sys_compute(&program);
            }
            continue;
        }

        let keep_running = exec(&line);
        // A wipe scrubs the whole heap and reinitialises the allocator. The
        // String holding this command was allocated in the old heap and must
        // not be freed into the fresh allocator after that reset.
        if wipe::generation() != generation {
            core::mem::forget(line);
            // The wipe scrubbed the free stack below its own SP. Returning to
            // this loop exposed the now-dead caller frames; scrub that free
            // region too before more commands allocate there.
            let sp = crate::wipe::current_sp();
            let (sb, st) = crate::mem::stack_region_range();
            let (ws, wt) = crate::wipe::shell_wipe_stack_range();
            let base = if sp > sb && sp <= st {
                Some(sb)
            } else if sp > ws && sp <= wt {
                Some(ws)
            } else {
                None
            };
            if let Some(base) = base {
                let daif = crate::exceptions::save_disable_irqs();
                unsafe { crate::wipe::scrub_stack_range_leaf(base, sp) };
                crate::exceptions::restore_irqs(daif);
            }
        }
        if !keep_running {
            syscall::sys_exit(0);
        }
    }
}
