//! A small interactive shell over the UART. Reads a line, parses it, and runs a
//! built-in command. The line editor supports insert-anywhere editing, left and
//! right cursor movement, delete, and an up/down command history. The same
//! `exec` dispatcher is driven both by the live interactive loop and by the
//! scripted boot demo, so the commands are exercised either way.

use alloc::string::String;
use alloc::vec::Vec;

use crate::history::History;
use crate::runqueue::{State, MAX_TASKS};
use crate::sync::SpinLock;
use crate::{mem, persistence, print, println, sched, session, syscall, timer, uart, wipe};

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

/// Extract the value part of `vault put <key> <value...>`, i.e. everything after
/// the key token. Returns "" if the line is malformed.
fn value_after<'a>(line: &'a str, key: &str) -> &'a str {
    let after_put = match line.trim().strip_prefix("vault") {
        Some(r) => match r.trim_start().strip_prefix("put") {
            Some(s) => s.trim_start(),
            None => return "",
        },
        None => return "",
    };
    match after_put.strip_prefix(key) {
        Some(rest) => rest.trim_start(),
        None => "",
    }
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
            println!("  session start        start an ephemeral agent session");
            println!("  run <task> [arg]     run an agent task (hello|sum [n]|vault-demo|caps)");
            println!("  compute <expr>       run a Kindling program (needs CAP_COMPUTE)");
            println!("  compute              then lines, end with '.'  (multi-line program)");
            println!("  vault put <k> <v>    store a secret encrypted in RAM");
            println!("  vault get <k>        decrypt and show a secret");
            println!("  vault list           list stored secret names");
            println!("  vault grant <k> <host[:port]>  bind a secret to one HTTPS destination");
            println!("  vault revoke <k>     revoke that secret-use grant");
            println!("  cap net              grant the revocable network capability");
            println!("  cap net host <host[:port]>  grant fetch to one exact destination only");
            println!("  cap revoke net       revoke the network capability");
            println!("  net <msg>            round-trip a message over CAP_NET (needs CAP_NET)");
            println!("  fetch [-k] <url>     HTTP/1.1 GET over http:// or TLS 1.3 https:// (needs CAP_NET)");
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
        "session" => match parts.next() {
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
        "vault" => match parts.next() {
            Some("put") => {
                if let Some(key) = parts.next() {
                    let val = value_after(line, key);
                    if val.is_empty() {
                        println!("usage: vault put <key> <value>");
                    } else {
                        session::vault_put(key, val.as_bytes());
                    }
                } else {
                    println!("usage: vault put <key> <value>");
                }
            }
            Some("get") => match parts.next() {
                Some(key) => {
                    session::vault_get(key);
                }
                None => println!("usage: vault get <key>"),
            },
            Some("list") => session::vault_list(),
            Some("grant") => {
                let key = parts.next();
                let dest = parts.next();
                match (key, dest, parts.next()) {
                    (Some(key), Some(dest), None) => {
                        if let Some((host, port)) = split_host_port(dest) {
                            if session::grant_secret_use(key, host, port) {
                                println!(
                                    "[broker] granted '{}' for https://{}:{}",
                                    key, host, port
                                );
                            } else {
                                println!("[broker] grant failed: secret missing, invalid host, or grant table full");
                            }
                        } else {
                            println!("[broker] grant failed: host[:port] is invalid");
                        }
                    }
                    _ => {
                        println!("usage: vault grant <key> <host[:port]>");
                    }
                }
            }
            Some("revoke") => match parts.next() {
                Some(key) if parts.next().is_none() => {
                    if session::revoke_secret_use(key) {
                        println!("[broker] revoked '{}'", key);
                    } else {
                        println!("[broker] no grant for '{}'", key);
                    }
                }
                _ => println!("usage: vault revoke <key>"),
            },
            _ => println!("usage: vault put|get|list|grant|revoke ..."),
        },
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
                                    println!("[netcap] granted fetch to {}:{}", host, port);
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
        "residue" => {
            let rest = line.strip_prefix("residue").unwrap_or("").trim();
            let mut needle = [0u8; 64];
            match decode_hex(rest, &mut needle) {
                Some(n) if n >= 4 => {
                    let r = crate::amnesia::scan_all(&needle[..n]);
                    println!(
                        "[residue] vault={} frames={} netbuf={} heap={} stack={} estack={} task_stacks={} history={} total={}",
                        r.vault,
                        r.frames,
                        r.netbuf,
                        r.heap,
                        r.stack,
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
        "wipe" => {
            syscall::sys_wipe();
        }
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

const PROMPT: &str = "aurora> ";
const MAX_LINE: usize = 4096;

/// Redraw the whole prompt line and reposition the cursor. Used for edits that
/// change the middle of the line and for history recall.
fn redraw(buf: &[u8], cursor: usize) {
    let s = core::str::from_utf8(buf).unwrap_or("");
    // Return to column 0, erase the line, reprint prompt + content.
    print!("\r\x1b[K{}{}", PROMPT, s);
    // Reposition: back to column 0, then forward past the prompt and cursor.
    let col = PROMPT.len() + cursor;
    print!("\r");
    if col > 0 {
        print!("\x1b[{}C", col);
    }
}

/// Read one edited line from the UART with history support. The prompt is
/// already printed by the caller.
fn read_line(history: &History) -> String {
    let mut buf: Vec<u8> = Vec::new();
    let mut cursor: usize = 0;
    let mut hist_idx: Option<usize> = None;
    loop {
        let c = uart::getc();
        match c {
            b'\r' | b'\n' => {
                println!();
                break;
            }
            0x7f | 0x08 => {
                if cursor > 0 {
                    buf.remove(cursor - 1);
                    cursor -= 1;
                    redraw(&buf, cursor);
                }
            }
            0x1b => {
                if uart::getc() == b'[' {
                    match uart::getc() {
                        b'A' => {
                            if !history.is_empty() {
                                let idx = match hist_idx {
                                    None => history.len() - 1,
                                    Some(0) => 0,
                                    Some(i) => i - 1,
                                };
                                hist_idx = Some(idx);
                                buf = history.get(idx).unwrap_or("").as_bytes().to_vec();
                                cursor = buf.len();
                                redraw(&buf, cursor);
                            }
                        }
                        b'B' => match hist_idx {
                            Some(i) if i + 1 < history.len() => {
                                hist_idx = Some(i + 1);
                                buf = history.get(i + 1).unwrap_or("").as_bytes().to_vec();
                                cursor = buf.len();
                                redraw(&buf, cursor);
                            }
                            Some(_) => {
                                hist_idx = None;
                                buf.clear();
                                cursor = 0;
                                redraw(&buf, cursor);
                            }
                            None => {}
                        },
                        b'C' => {
                            if cursor < buf.len() {
                                cursor += 1;
                                print!("\x1b[C");
                            }
                        }
                        b'D' => {
                            if cursor > 0 {
                                cursor -= 1;
                                print!("\x1b[D");
                            }
                        }
                        b'3' => {
                            let _ = uart::getc(); // consume the trailing '~'
                            if cursor < buf.len() {
                                buf.remove(cursor);
                                redraw(&buf, cursor);
                            }
                        }
                        _ => {}
                    }
                }
            }
            c if (0x20..0x7f).contains(&c) && buf.len() < MAX_LINE => {
                buf.insert(cursor, c);
                cursor += 1;
                if cursor == buf.len() {
                    let one = [c];
                    print!("{}", core::str::from_utf8(&one).unwrap_or("?"));
                } else {
                    redraw(&buf, cursor);
                }
            }
            _ => {}
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// Interactive read-eval-print loop over the UART. Exits on the `exit` command.
pub fn run() -> ! {
    loop {
        print!("{}", PROMPT);
        let line = {
            let history = HISTORY.lock();
            read_line(&history)
        };
        // Never keep a typed vault secret in the recallable command history.
        // (It is still on the host operator's terminal, which is outside the
        // machine's wipe boundary.) Other commands are recorded normally.
        if line.trim_start().starts_with("vault put ") {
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
        }
        if !keep_running {
            syscall::sys_exit(0);
        }
    }
}
