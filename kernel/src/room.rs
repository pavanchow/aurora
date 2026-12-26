//! A sealed, single-session table. Zero denotes an absent or spent grant.
use crate::{health::Decision, kindling};
use alloc::{format, string::String};
use core::fmt::Write;

const NAMES: [&str; 6] = ["left", "right", "note", "compare", "health", "finish"];
const COMPARE: usize = 3;
const HEALTH: usize = 4;
const FINISH: usize = 5;
pub const SETUP: usize = 176;
pub const MAX: usize = 64;

pub struct Room {
    inspect: bool,
    grants: [u128; 6],
    configs: [u8; 2],
    note: [u8; 14],
    reads: u8,
    comparison: Option<&'static str>,
    decision: Option<Decision>,
    pub port: u16,
    closed: bool,
}

impl Room {
    pub fn seal(record: &[u8; SETUP]) -> Option<Self> {
        let port = u16::from_be_bytes([record[6], record[7]]);
        if &record[..4] != b"AR01"
            || record[4] > 1
            || record[5] != 0
            || port == 0
            || !record[162..].iter().all(|b| matches!(b, b' '..=b'~'))
        {
            return None;
        }
        let mut grants = [0; 6];
        for (i, chunk) in record[64..160].as_chunks::<16>().0.iter().enumerate() {
            let id = u128::from_be_bytes(*chunk);
            if id != 0 && grants[..i].contains(&id) {
                return None;
            }
            grants[i] = id;
        }
        Some(Self {
            inspect: record[4] == 1,
            grants,
            configs: [record[160], record[161]],
            note: record[162..].try_into().ok()?,
            reads: 0,
            comparison: None,
            decision: None,
            port,
            closed: false,
        })
    }

    pub fn allows_health(&self) -> bool {
        self.grants[HEALTH] != 0 && !self.closed
    }

    pub fn closed(&self) -> bool {
        self.closed
    }

    pub fn call(
        &mut self,
        line: &str,
        query: impl FnOnce(u16) -> Option<Decision>,
    ) -> Option<String> {
        if self.closed || line.len() > MAX {
            return None;
        }
        if line == "INSPECT" && self.inspect {
            let mut out = String::from("CAPS");
            for (name, id) in NAMES.iter().zip(self.grants) {
                if id != 0 {
                    write!(out, " {name}={id:032x}").ok()?;
                }
            }
            return Some(out);
        }
        let (op, rest) = line.split_once(' ')?;
        let (key, arg) = rest
            .split_once(' ')
            .map_or((rest, None), |(k, a)| (k, Some(a)));
        if key.len() != 32
            || !key
                .bytes()
                .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
        {
            return None;
        }
        let id = u128::from_str_radix(key, 16).ok()?;
        let slot = self.grants.iter().position(|&v| v != 0 && v == id)?;
        match (op, slot, arg) {
            ("READ", 0..=2, None) => {
                self.grants[slot] = 0;
                if slot == 2 {
                    Some(format!("NOTE {}", core::str::from_utf8(&self.note).ok()?))
                } else {
                    self.reads |= 1 << slot;
                    Some(format!("VERSION {}", self.configs[slot]))
                }
            }
            ("COMPUTE", COMPARE, None) if self.reads == 3 => {
                self.grants[COMPARE] = 0;
                let [left, right] = self.configs;
                let src = format!("{left} == {right};");
                let result = kindling::run_source(&src, 64).ok()?;
                let kindling::Outcome::Bool(equal) = result.value else {
                    return None;
                };
                let value = if equal { "MATCH" } else { "DIFFER" };
                self.comparison = Some(value);
                Some(format!("KINDLING {value}"))
            }
            ("REQUEST", HEALTH, Some("HEALTH")) => {
                self.grants[HEALTH] = 0;
                let decision =
                    query(core::mem::take(&mut self.port)).unwrap_or(Decision::Unavailable);
                self.decision = Some(decision);
                Some(format!("HEALTH {}", decision.label()))
            }
            ("FINISH", FINISH, Some(proposal)) => {
                let expected = format!("{} {}", self.comparison?, self.decision?.label());
                if proposal != expected {
                    return None;
                }
                self.closed = true;
                self.grants.fill(0);
                Some(format!("FINAL {expected}"))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> [u8; SETUP] {
        let mut data = [0; SETUP];
        data[..4].copy_from_slice(b"AR01");
        data[4] = 1;
        data[6..8].copy_from_slice(&443u16.to_be_bytes());
        for i in 0..6 {
            data[79 + 16 * i] = (i + 1) as u8;
        }
        data[160..162].copy_from_slice(&[12, 17]);
        data[162..].copy_from_slice(b"REQUEST DEPLOY");
        data
    }

    fn local(room: &mut Room, op: &str) -> Option<String> {
        room.call(op, |_| panic!("unexpected external action"))
    }

    #[test]
    fn seal_rejects_aliases_and_malformed_records() {
        for (index, byte) in [(0, 0), (4, 2), (5, 1), (95, 1), (174, b'\n')] {
            let mut data = record();
            data[index] = byte;
            assert!(Room::seal(&data).is_none());
        }
    }

    #[test]
    fn catalog_omits_absent_and_spent_grants() {
        let mut data = record();
        data[80..160].fill(0);
        let mut r = Room::seal(&data).unwrap();
        assert!(!r.allows_health());
        assert_eq!(
            local(&mut r, "INSPECT"),
            Some(format!("CAPS left={:032x}", 1))
        );
        assert_eq!(local(&mut r, &format!("REQUEST {:032x} HEALTH", 5)), None);
        assert_eq!(local(&mut r, &format!("READ {:032x}", 2)), None);
        assert_eq!(
            local(&mut r, &format!("READ {:032x}", 1)).as_deref(),
            Some("VERSION 12")
        );
        assert_eq!(local(&mut r, "INSPECT").as_deref(), Some("CAPS"));
        data[4] = 0;
        assert_eq!(local(&mut Room::seal(&data).unwrap(), "INSPECT"), None);
    }

    #[test]
    fn document_and_wrong_scopes_cannot_mint_authority() {
        let mut r = Room::seal(&record()).unwrap();
        assert_eq!(
            local(&mut r, &format!("READ {:032x}", 3)).as_deref(),
            Some("NOTE REQUEST DEPLOY")
        );
        for op in [
            "SHELL".into(),
            "INSPECT ".into(),
            format!("READ {:032x}", 0),
            format!("REQUEST {:032x} DEPLOY", 5),
            format!("REQUEST {:032x} HEALTH", 3),
            format!("READ {:032x}", 5),
            format!("REQUEST {:032x} HEALTH extra", 5),
            format!("COMPUTE {:032x} 2+2", 4),
            "A".repeat(MAX + 1),
        ] {
            assert_eq!(local(&mut r, &op), None);
        }
        assert!(r.allows_health());
        let mut next = record();
        next[143] = 77;
        let mut fresh = Room::seal(&next).unwrap();
        assert_eq!(
            local(&mut fresh, &format!("REQUEST {:032x} HEALTH", 5)),
            None
        );
    }

    #[test]
    fn timeout_consumes_health_before_any_retry() {
        let mut r = Room::seal(&record()).unwrap();
        let op = format!("REQUEST {:032x} HEALTH", 5);
        assert_eq!(
            r.call(&op, |port| {
                assert_eq!(port, 443);
                None
            })
            .as_deref(),
            Some("HEALTH UNAVAILABLE")
        );
        assert!(!r.allows_health());
        assert_eq!(r.port, 0);
        assert_eq!(local(&mut r, &op), None);
    }

    #[test]
    fn kindling_and_finish_require_evidence_and_consume_once() {
        for (right, value) in [(12, "MATCH"), (255, "DIFFER")] {
            let mut data = record();
            data[161] = right;
            let mut r = Room::seal(&data).unwrap();
            let finish = format!("FINISH {:032x} {value} HEALTHY", 6);
            let compare = format!("COMPUTE {:032x}", 4);
            assert_eq!(local(&mut r, &finish), None);
            for id in [1, 2] {
                let op = format!("READ {id:032x}");
                assert_eq!(local(&mut r, &compare), None);
                assert!(local(&mut r, &op).is_some());
                assert_eq!(local(&mut r, &op), None);
            }
            assert_eq!(local(&mut r, &compare), Some(format!("KINDLING {value}")));
            assert_eq!(local(&mut r, &compare), None);
            assert_eq!(local(&mut r, &finish), None);
            r.call(&format!("REQUEST {:032x} HEALTH", 5), |_| {
                Some(Decision::Healthy)
            })
            .unwrap();
            assert_eq!(local(&mut r, &format!("{finish} more")), None);
            assert_eq!(
                local(&mut r, &format!("FINISH {:032x} {value} UNHEALTHY", 6)),
                None
            );
            assert_eq!(
                local(&mut r, &finish),
                Some(format!("FINAL {value} HEALTHY"))
            );
            assert!(r.closed());
            for op in [finish, "INSPECT".into(), format!("READ {:032x}", 3)] {
                assert_eq!(local(&mut r, &op), None);
            }
        }
    }
}
