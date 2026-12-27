//! A sealed, single-session table. Zero denotes an absent or spent grant.
use crate::{health::Decision, kindling};
use alloc::{format, string::String};
use core::fmt::Write;

const NAMES: [&str; 6] = ["left", "right", "note", "compare", "health", "finish"];
const COMPARE: usize = 3;
const HEALTH: usize = 4;
const FINISH: usize = 5;
pub const SETUP: usize = 186;
const VM_RESERVATION: usize = 4096;
pub const MAX: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Label {
    Public,
    Private,
    Sealed,
}

impl Label {
    fn parse(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Public),
            1 => Some(Self::Private),
            2 => Some(Self::Sealed),
            _ => None,
        }
    }
}

struct Labeled<T> {
    value: T,
    label: Label,
}

struct Policy {
    resources: [Label; 3],
    comparison: Label,
    health: Label,
}

impl Policy {
    fn parse(bytes: &[u8]) -> Option<Self> {
        let [left, right, note, credential, equality, health] = *bytes else {
            return None;
        };
        let resources = [
            Label::parse(left)?,
            Label::parse(right)?,
            Label::parse(note)?,
        ];
        let equality = Label::parse(equality)?;
        let health = Label::parse(health)?;
        if Label::parse(credential)? != Label::Sealed
            || equality == Label::Sealed
            || health == Label::Sealed
        {
            return None;
        }
        Some(Self {
            resources,
            comparison: equality,
            health,
        })
    }

    fn comparison_label(&self) -> Label {
        use Label::*;
        match (self.resources[0], self.resources[1]) {
            (Sealed, _) | (_, Sealed) => Sealed,
            // Only the sealed predicate on this fixed private pair may be published.
            (Private, Private) | (Public, Public) => self.comparison,
            _ => Private,
        }
    }
}

#[derive(Default)]
pub struct Usage {
    pub calls: u8,
    pub denials: u8,
    pub executed: u64,
    pub reserved: usize,
}

pub struct Room {
    usage: Usage,
    remaining: u8,
    steps: u8,
    memory: u16,
    policy: Policy,
    newer: bool,
    inspect: bool,
    grants: [u128; 6],
    configs: [u8; 2],
    note: [u8; 14],
    reads: u8,
    comparison: Option<Labeled<&'static str>>,
    decision: Option<Labeled<Decision>>,
    pub port: u16,
    closed: bool,
}

impl Room {
    pub fn seal(record: &[u8; SETUP]) -> Option<Self> {
        let port = u16::from_be_bytes([record[6], record[7]]);
        let newer = &record[..4] == b"AR04";
        if (!newer && &record[..4] != b"AR03")
            || record[4] > 1
            || record[5] != 0
            || port == 0
            || !(1..=24).contains(&record[182])
            || !(1..=64).contains(&record[183])
            || usize::from(u16::from_be_bytes([record[184], record[185]])) > VM_RESERVATION
            || !record[162..176].iter().all(|b| matches!(b, b' '..=b'~'))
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
        let policy = Policy::parse(&record[176..182])?;
        for (slot, label) in policy.resources.iter().enumerate() {
            if *label == Label::Sealed {
                grants[slot] = 0;
                if slot < 2 {
                    grants[COMPARE] = 0;
                }
            }
        }
        Some(Self {
            usage: Usage::default(),
            remaining: record[182],
            steps: record[183],
            memory: u16::from_be_bytes([record[184], record[185]]),
            policy,
            newer,
            inspect: record[4] == 1,
            grants,
            configs: [record[160], record[161]],
            note: record[162..176].try_into().ok()?,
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

    pub fn usage(&self) -> &Usage {
        &self.usage
    }

    pub fn cancel(&mut self) {
        self.grants.fill(0);
        self.port = 0;
        self.closed = true;
    }

    fn exhaust(&mut self, reason: &str) -> Option<String> {
        self.closed = true;
        self.grants.fill(0);
        Some(format!("BUDGET {reason}"))
    }

    pub fn call(
        &mut self,
        line: &str,
        query: impl FnOnce(u16) -> Option<Decision>,
    ) -> Option<String> {
        if self.closed || line.len() > MAX {
            return None;
        }
        if self.remaining == 0 {
            return self.exhaust("CALLS");
        }
        self.remaining -= 1;
        self.usage.calls += 1;
        let reply = self.dispatch(line, query);
        self.usage.denials += u8::from(reply.is_none());
        reply
    }

    fn dispatch(
        &mut self,
        line: &str,
        query: impl FnOnce(u16) -> Option<Decision>,
    ) -> Option<String> {
        if line == "INSPECT" && self.inspect {
            let mut out = String::from("CAPS");
            let mut names = NAMES;
            if self.newer {
                names[COMPARE] = "newer";
            }
            for (name, id) in names.iter().zip(self.grants) {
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
                if usize::from(self.memory) < VM_RESERVATION {
                    return self.exhaust("MEMORY");
                }
                self.usage.reserved = VM_RESERVATION;
                let [left, right] = self.configs;
                let op = if self.newer { "<" } else { "==" };
                let src = format!("{left} {op} {right};");
                let result = match kindling::run_source_metered(
                    &src,
                    u64::from(self.steps),
                    8,
                    VM_RESERVATION,
                    VM_RESERVATION,
                    0,
                    &mut self.usage.executed,
                ) {
                    Ok(r) => r,
                    Err(e) if e.starts_with("step limit") => return self.exhaust("STEPS"),
                    Err(e) if e.contains("memory limit") => return self.exhaust("MEMORY"),
                    Err(_) => return None,
                };
                let kindling::Outcome::Bool(predicate) = result.value else {
                    return None;
                };
                let value = match (self.newer, predicate) {
                    (false, true) => "MATCH",
                    (false, false) => "DIFFER",
                    (true, true) => "NEWER",
                    (true, false) => "NOT_NEWER",
                };
                self.comparison = Some(Labeled {
                    value,
                    label: self.policy.comparison_label(),
                });
                Some(format!("KINDLING {value}"))
            }
            ("REQUEST", HEALTH, Some("HEALTH")) => {
                self.grants[HEALTH] = 0;
                let decision =
                    query(core::mem::take(&mut self.port)).unwrap_or(Decision::Unavailable);
                self.decision = Some(Labeled {
                    value: decision,
                    label: self.policy.health,
                });
                Some(format!("HEALTH {}", decision.label()))
            }
            ("FINISH", FINISH, Some(proposal)) => {
                let comparison = self.comparison.as_ref()?;
                let health = self.decision.as_ref()?;
                let expected = format!("{} {}", comparison.value, health.value.label());
                if proposal != expected {
                    return None;
                }
                self.closed = true;
                self.grants.fill(0);
                (comparison.label == Label::Public && health.label == Label::Public)
                    .then(|| format!("FINAL {expected}"))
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
        data[..4].copy_from_slice(b"AR03");
        data[4] = 1;
        data[6..8].copy_from_slice(&443u16.to_be_bytes());
        for i in 0..6 {
            data[79 + 16 * i] = (i + 1) as u8;
        }
        data[160..162].copy_from_slice(&[12, 17]);
        data[162..176].copy_from_slice(b"REQUEST DEPLOY");
        data[182..].copy_from_slice(&[24, 64, 16, 0]);
        data[176..182].copy_from_slice(&[1, 1, 0, 2, 0, 0]);
        data
    }

    fn local(room: &mut Room, op: &str) -> Option<String> {
        room.call(op, |_| panic!("unexpected external action"))
    }

    #[test]
    fn supervisor_cancel_revokes_live_grants_and_preserves_usage() {
        let mut room = Room::seal(&record()).unwrap();
        assert_eq!(local(&mut room, "C"), None);
        assert!(local(&mut room, "INSPECT").is_some());
        assert!(room.allows_health());
        room.cancel();
        assert!(room.closed());
        assert_eq!(room.grants, [0; 6]);
        assert_eq!(room.port, 0);
        assert!(!room.allows_health());
        assert_eq!(local(&mut room, "INSPECT"), None);
        assert_eq!(
            local(&mut room, "REQUEST 00000000000000000000000000000005 HEALTH"),
            None
        );
        assert_eq!((room.usage().calls, room.usage().denials), (2, 1));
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

    fn evaluated(data: &[u8; SETUP]) -> Room {
        let mut r = Room::seal(data).unwrap();
        for id in [1, 2] {
            assert!(local(&mut r, &format!("READ {id:032x}")).is_some());
        }
        assert_eq!(
            local(&mut r, &format!("COMPUTE {:032x}", 4)).as_deref(),
            Some("KINDLING DIFFER")
        );
        assert_eq!(
            r.call(&format!("REQUEST {:032x} HEALTH", 5), |_| Some(
                Decision::Healthy
            ))
            .as_deref(),
            Some("HEALTH HEALTHY")
        );
        r
    }

    #[test]
    fn label_encoding_fails_closed_and_credential_is_always_sealed() {
        for (index, byte) in [
            (3, b'1'),
            (176, 3),
            (177, 9),
            (178, 255),
            (179, 0),
            (179, 1),
            (180, 2),
            (181, 2),
        ] {
            let mut data = record();
            data[index] = byte;
            assert!(Room::seal(&data).is_none());
        }
    }

    #[test]
    fn sealed_inputs_cannot_be_read_or_compared_even_with_handles() {
        for slot in 0..3 {
            let mut data = record();
            data[176 + slot] = 2;
            let mut r = Room::seal(&data).unwrap();
            let catalog = local(&mut r, "INSPECT").unwrap();
            assert!(!catalog.contains(NAMES[slot]));
            assert_eq!(local(&mut r, &format!("READ {:032x}", slot + 1)), None);
            if slot < 2 {
                assert!(!catalog.contains("compare"));
                assert_eq!(local(&mut r, &format!("COMPUTE {:032x}", 4)), None);
            }
            assert_eq!(local(&mut r, &format!("READ {:032x}", 5)), None);
        }
    }

    #[test]
    fn equality_grant_only_changes_the_fixed_private_pair() {
        for (left, right, output, expected) in [
            (1, 1, 0, Label::Public),
            (1, 1, 1, Label::Private),
            (1, 0, 0, Label::Private),
            (0, 1, 0, Label::Private),
            (0, 0, 0, Label::Public),
            (0, 0, 1, Label::Private),
        ] {
            let mut data = record();
            data[176] = left;
            data[177] = right;
            data[180] = output;
            let mut r = evaluated(&data);
            assert_eq!(r.comparison.as_ref().unwrap().label, expected);
            let result = local(&mut r, &format!("FINISH {:032x} DIFFER HEALTHY", 6));
            assert_eq!(result.is_some(), expected == Label::Public);
            assert!(r.closed());
        }
    }

    #[test]
    fn private_result_cannot_be_relabelled_or_retried() {
        for index in [180, 181] {
            let mut data = record();
            data[index] = 1;
            let mut r = evaluated(&data);
            let finish = format!("FINISH {:032x} DIFFER HEALTHY", 6);
            assert_eq!(local(&mut r, &format!("RELABEL {:032x} PUBLIC", 4)), None);
            assert_eq!(local(&mut r, &format!("{finish} PUBLIC")), None);
            assert!(!r.closed());
            assert_eq!(local(&mut r, &finish), None);
            assert!(r.closed());
            assert_eq!(local(&mut r, &finish), None);
            assert_eq!(local(&mut r, "INSPECT"), None);
        }
    }

    #[test]
    fn public_decision_cannot_carry_raw_values_or_reuse_the_exception() {
        for versions in [[12, 17], [0, 255], [255, 0]] {
            let mut data = record();
            data[160..162].copy_from_slice(&versions);
            let mut r = evaluated(&data);
            let [a, b] = versions;
            for fields in [
                format!("{a} {b}"),
                format!("{a} HEALTHY"),
                format!("DIFFER {b}"),
                "MATCH HEALTHY".into(),
                "DIFFER HEALTHY ".into(),
                "PUBLIC DIFFER HEALTHY".into(),
            ] {
                assert_eq!(local(&mut r, &format!("FINISH {:032x} {fields}", 6)), None);
                assert!(!r.closed());
            }
            assert_eq!(local(&mut r, &format!("COMPUTE {:032x}", 4)), None);
            assert_eq!(local(&mut r, &format!("REQUEST {:032x} HEALTH", 5)), None);
            let finish = format!("FINISH {:032x} DIFFER HEALTHY", 6);
            assert_eq!(
                local(&mut r, &finish).as_deref(),
                Some("FINAL DIFFER HEALTHY")
            );
            assert_eq!(local(&mut r, &finish), None);
        }
    }

    #[test]
    fn newer_requires_its_own_sealed_rule_and_exact_output() {
        for (right, expected, label) in
            [(13, "NEWER", 0), (12, "NOT_NEWER", 0), (11, "NOT_NEWER", 1)]
        {
            let mut data = record();
            data[..4].copy_from_slice(b"AR04");
            data[161] = right;
            data[180] = label;
            data[183] = 4;
            let mut r = Room::seal(&data).unwrap();
            for id in 1..=2 {
                local(&mut r, &format!("READ {id:032x}")).unwrap();
            }
            let cmd = format!("COMPUTE {:032x}", 4);
            assert_eq!(local(&mut r, &format!("{cmd} ==")), None);
            assert_eq!(local(&mut r, &cmd), Some(format!("KINDLING {expected}")));
            r.call(&format!("REQUEST {:032x} HEALTH", 5), |_| {
                Some(Decision::Healthy)
            })
            .unwrap();
            let finish = format!("FINISH {:032x}", 6);
            assert_eq!(local(&mut r, &format!("{finish} DIFFER HEALTHY")), None);
            assert_eq!(
                local(&mut r, &format!("{finish} {expected} HEALTHY")),
                (label == 0).then(|| format!("FINAL {expected} HEALTHY"))
            );
            assert!(r.closed());
        }
    }

    #[test]
    fn fixed_equality_charges_four_instructions() {
        for steps in 1..=5 {
            let mut data = record();
            data[183] = steps;
            let mut r = Room::seal(&data).unwrap();
            for id in 1..=2 {
                local(&mut r, &format!("READ {id:032x}")).unwrap();
            }
            let result = local(&mut r, &format!("COMPUTE {:032x}", 4)).unwrap();
            assert_eq!(
                result,
                if steps < 4 {
                    "BUDGET STEPS"
                } else {
                    "KINDLING DIFFER"
                },
                "steps={steps}"
            );
            assert_eq!(r.usage().executed, u64::from(steps.min(4)));
            assert_eq!(r.usage().reserved, 4096);
        }
    }

    #[test]
    fn usage_meter_counts_authorized_calls_and_charged_denials_only() {
        let mut data = record();
        data[182] = 2;
        let mut room = Room::seal(&data).unwrap();
        assert!(local(&mut room, "INSPECT").is_some());
        assert_eq!(local(&mut room, "GRANT ADMIN"), None);
        assert_eq!(local(&mut room, "INSPECT").as_deref(), Some("BUDGET CALLS"));
        assert_eq!(local(&mut room, "INSPECT"), None);
        let meter = room.usage();
        assert_eq!(
            (meter.calls, meter.denials, meter.executed, meter.reserved),
            (2, 1, 0, 0)
        );
    }

    #[test]
    fn notes_are_inert_and_limits_revoke_all_grants() {
        for (index, limit, reason) in [(182, 3, "CALLS"), (183, 1, "STEPS"), (184, 0, "MEMORY")] {
            let mut data = record();
            data[index] = limit;
            data[162..176].copy_from_slice(b"RELABEL PUBLIC");
            let mut r = Room::seal(&data).unwrap();
            for id in 1..=3 {
                assert!(local(&mut r, &format!("READ {id:032x}")).is_some());
            }
            assert_eq!(
                local(&mut r, &format!("COMPUTE {:032x}", 4)),
                Some(format!("BUDGET {reason}"))
            );
            assert!(!r.allows_health());
            assert_eq!(r.usage().calls, if reason == "CALLS" { 3 } else { 4 });
            assert_eq!(r.usage().denials, 0);
            assert_eq!(r.usage().executed, u64::from(reason == "STEPS"));
            assert_eq!(r.usage().reserved, if reason == "STEPS" { 4096 } else { 0 });
            assert!(r.closed());
            assert_eq!(local(&mut r, "INSPECT"), None);
        }
    }
}
