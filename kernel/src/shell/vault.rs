//! The `vault` shell command body. It calls the session/vault domain APIs;
//! this module owns no crypto or capability policy.

use crate::{print, println, session};

use super::split_host_port;

/// Dispatch `vault` after the command word has been consumed.
pub(super) fn run(line: &str, parts: &mut core::str::SplitWhitespace<'_>) {
    match parts.next() {
        Some("put") => {
            if let Some(key) = parts.next() {
                if parts.next().is_some() {
                    // Legacy inline form. Its value was echoed by the line
                    // editor and can land in host/container logs. Keep it for
                    // test scripts, but warn and prefer the hidden prompt.
                    let val = value_after(line, key);
                    if val.is_empty() {
                        println!("usage: vault put <key>  (value is read without echo)");
                    } else {
                        println!("[vault] note: inline value is echoed; prefer 'vault put <key>' and the hidden prompt");
                        session::vault_put(key, val.as_bytes());
                    }
                } else {
                    print!("value (hidden): ");
                    let mut val = super::editor::read_hidden();
                    if val.is_empty() {
                        println!("[vault] empty value rejected");
                    } else {
                        session::vault_put(key, &val);
                    }
                    crate::zeroize::bytes(&mut val);
                }
            } else {
                println!("usage: vault put <key>  (value is read without echo)");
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
            let path = parts.next();
            let quota = parts.next();
            let extra = parts.next();
            let max_response = match quota {
                Some(v) => match v.parse::<u32>() {
                    Ok(0) | Err(_) => {
                        println!("[broker] grant failed: max response bytes must be a positive integer");
                        return;
                    }
                    Ok(n) => Some(n),
                },
                None => None,
            };
            match (key, dest, extra) {
                (Some(key), Some(dest), None) => {
                    if let Some((host, port)) = split_host_port(dest) {
                        if session::grant_secret_use(key, host, port, path, max_response) {
                            println!(
                                "[broker] granted '{}' for https://{}:{}{} (max response {} bytes)",
                                key,
                                host,
                                port,
                                path.unwrap_or(" (any path)"),
                                max_response.unwrap_or(32768)
                            );
                        } else {
                            println!("[broker] grant failed: secret missing, invalid host/path, or grant table full");
                        }
                    } else {
                        println!("[broker] grant failed: host[:port] is invalid");
                    }
                }
                _ => {
                    println!("usage: vault grant <key> <host[:port]> [exact-path [max-response-bytes]]");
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
    }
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
