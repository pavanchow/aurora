//! The `vault` shell command body. It calls the session/vault domain APIs;
//! this module owns no crypto or capability policy.

use crate::{println, session};

use super::split_host_port;

/// Dispatch `vault` after the command word has been consumed.
pub(super) fn run(line: &str, parts: &mut core::str::SplitWhitespace<'_>) {
    match parts.next() {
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
                            println!("[broker] granted '{}' for https://{}:{}", key, host, port);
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
