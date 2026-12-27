use super::*;

const BASE: usize = 0x0280_4000;
const STAMP: u64 = 0x1020304050607080;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    Carrier(usize),
    LostWrite(usize),
    Stale,
    Late,
    Freeze(usize, bool),
    Extra,
    BadAddress(usize),
    Status(u32),
    Payload(usize),
    Timer,
    Dirty,
}

struct Script {
    regs: Vec<u32>,
    memory: Vec<u8>,
    fault: Fault,
    reads: usize,
    published: usize,
    doorbells: usize,
    stops: Vec<usize>,
    invalidated: bool,
    delays: usize,
    drained: bool,
    scrubs: usize,
    mdio: u32,
}

impl Script {
    fn new(fault: Fault) -> Self {
        let mut regs = vec![0; 0x5050 / 4];
        regs[0] = 0x0600_0000;
        regs[0x3048 / 4] = 0x20001;
        regs[0x5048 / 4] = 0x20001;
        Self {
            regs,
            memory: vec![0xff; 0x20800],
            fault,
            reads: 0,
            published: 0,
            doorbells: 0,
            stops: vec![],
            invalidated: false,
            delays: 0,
            drained: false,
            scrubs: 0,
            mdio: 0,
        }
    }

    fn stopped(&self) -> bool {
        [0x3044, 0x5044]
            .into_iter()
            .all(|r| self.regs[r / 4] == 0 && self.regs[(r + 4) / 4] == 0x20001)
    }

    fn execute(&mut self, lease: &Lease) -> Result<(), Error> {
        exercise(lease, self, BASE, BASE + 0x40000, STAMP)
    }

    fn submit(&mut self) {
        assert_eq!(self.doorbells, 0);
        assert_eq!(self.published, 1);
        assert_eq!(self.reads, 10);
        for (r, v) in [
            (0x808, 0x800b),
            (0xe50, 1 << 16),
            (0x3044, 0x20001),
            (0x5044, 0x20001),
            (0x3040, 0x10000),
            (0x5040, 0x10000),
            (0x301c, 191),
            (0x501c, 191),
            (0x3010, 0x400800),
            (0x5010, 0x400800),
            (0x4000, 0x003c7fc0),
            (0x4004, BASE as u32 + 0x20000),
        ] {
            assert_eq!(self.regs[r / 4], v, "register {r:x}");
        }
        for i in 0..64 {
            let rx = 0x2000 / 4 + i * 3;
            assert_eq!(
                self.regs[rx..rx + 3],
                [0x08008000, (BASE + i * 2048) as u32, 0]
            );
            if i != 0 {
                let tx = 0x4000 / 4 + i * 3;
                assert_eq!(self.regs[tx..tx + 3], [0, 0, 0]);
            }
        }
        assert!(self.memory[..0x20000].iter().all(|&b| b == 0));
        let packet = &self.memory[0x20000..];
        assert_eq!(&packet[..14], b"\x02AUROR\x02PROBE\x88\xb5");
        assert_eq!(packet[14..22], STAMP.to_be_bytes());
        assert_eq!(packet[22..60], [0xa5; 38]);
        assert!(packet[60..].iter().all(|&b| b == 0));
        self.doorbells += 1;
        if self.fault == Fault::Stale {
            return;
        }
        self.memory.copy_within(0x20000..0x20000 + 60, 0);
        self.regs[0x5008 / 4] = 1;
        self.regs[0x3008 / 4] = 1;
        self.regs[0x2000 / 4] = 0x003c6000;
        match self.fault {
            Fault::Status(s) => self.regs[0x2000 / 4] = s,
            Fault::BadAddress(r) => self.regs[r / 4] ^= 1,
            Fault::Payload(i) => self.memory[i] ^= 1,
            Fault::Extra => self.regs[0x3008 / 4] += 1,
            _ => {}
        }
    }
}

impl Bus for Script {
    fn read(&mut self, reg: usize) -> u32 {
        assert!(reg.is_multiple_of(4));
        self.regs[reg / 4]
    }

    fn command(&mut self, value: u32) {
        if value & (1 << 29) == 0 {
            self.mdio = value;
            self.regs[0xe14 / 4] = value;
            return;
        }
        assert_eq!(value ^ self.mdio, 1 << 29);
        let sample = self.reads % 5;
        let reg = [2, 3, 0, 1, 1][sample];
        assert_eq!(self.mdio, 0x08200000 | (reg << 16));
        let mut data = [0x600d, 0x84a2, 0x1140, 0x7909, 0x7909][sample];
        if self.fault == Fault::Carrier(self.reads) {
            data |= 4;
        }
        self.regs[0xe14 / 4] = self.mdio | data;
        self.reads += 1;
    }
}

impl Port for Script {
    fn write(&mut self, reg: usize, value: u32) {
        assert!(reg.is_multiple_of(4));
        if self.fault == Fault::LostWrite(reg) {
            return;
        }
        self.regs[reg / 4] = value;
        match reg {
            0x3044 | 0x5044 => {
                let enabled = value != 0;
                if enabled {
                    assert_eq!(self.regs[0x808 / 4], 0x8008);
                    assert_eq!(self.published, 1);
                } else {
                    self.stops.push(reg);
                    if reg == 0x3044 && self.fault != Fault::Timer {
                        assert!(self.drained);
                    }
                }
                if self.fault != Fault::Freeze(reg, enabled) {
                    self.regs[(reg + 4) / 4] = if enabled { 0 } else { 0x20001 };
                }
                if !enabled && self.fault == Fault::Late {
                    self.regs[0x3008 / 4] += 1;
                }
            }
            0x500c if value == 1 => self.submit(),
            _ => {}
        }
    }

    fn delay_us(&mut self, us: u32) -> bool {
        self.delays += 1;
        if us == 10_000 {
            assert_eq!(self.stops.last(), Some(&0x5044));
            self.drained = true;
        }
        self.fault != Fault::Timer
    }

    fn zero(&mut self) {
        assert!(self.stopped());
        self.memory.fill(0);
        if self.published == 1 && self.fault == Fault::Dirty {
            self.memory[0x207ff] = 1;
        }
        self.scrubs += 1;
    }

    fn stage(&mut self, frame: &[u8; PACKET]) {
        assert!(self.stopped());
        self.memory[0x20000..0x20000 + 60].copy_from_slice(frame);
    }

    fn publish(&mut self) {
        assert!(self.stopped());
        self.published += 1;
    }

    fn invalidate(&mut self) {
        assert!(self.stopped() && self.drained && self.doorbells == 1);
        self.invalidated = true;
    }

    fn byte(&self, offset: usize) -> u8 {
        assert!(self.stopped() && (self.invalidated || self.published == 2));
        self.memory[offset]
    }
}

#[test]
fn single_loopback_checks_cache_order_then_clears_both_rings() {
    let lease = Lease::new();
    let mut bus = Script::new(Fault::None);
    assert_eq!(bus.execute(&lease), Ok(()));
    assert_eq!((bus.doorbells, bus.published, bus.scrubs), (1, 2, 2));
    assert!(bus.invalidated && bus.memory.iter().all(|&b| b == 0));
    for start in [0x2000 / 4, 0x4000 / 4] {
        assert_eq!(bus.regs[start..start + 3 * 64], [0; 192]);
    }
    assert!(lease.stop(&mut bus));
    assert_eq!(bus.stops, [0x5044, 0x3044]);
    assert_eq!(bus.execute(&lease), Err(Error::Unavailable));
    assert_eq!(bus.doorbells, 1);
}

#[test]
fn reject_aliased_truncated_or_misaligned_ranges_before_touching_hardware() {
    let mut bus = Script::new(Fault::None);
    for (start, end) in [
        (0, BYTES),
        (BASE + 1, BASE + BYTES + 1),
        (BASE, BASE + BYTES - 1),
        (BASE, BASE - 1),
        (0x40000000, 0x40100000),
        (usize::MAX - 63, 1),
    ] {
        assert_eq!(
            exercise(&Lease::new(), &mut bus, start, end, 10),
            Err(Error::Layout)
        );
    }
    assert_eq!((bus.reads, bus.published), (0, 0));
}

#[test]
fn reject_busy_device_unreadable_status_and_carrier() {
    for (r, v) in [
        (0, 0x08000000),
        (0x3044, 1),
        (0x5044, 1),
        (0x808, 1),
        (0x3048, 0),
        (0x5048, 1),
        (0x3048, u32::MAX),
    ] {
        let mut bus = Script::new(Fault::None);
        bus.regs[r / 4] = v;
        let lease = Lease::new();
        assert_eq!(bus.execute(&lease), Err(Error::Unavailable));
        assert!(!lease.stop(&mut bus));
        assert_eq!(bus.scrubs, 0);
    }
    for i in [3, 4, 8, 9] {
        let mut bus = Script::new(Fault::Carrier(i));
        assert_eq!(bus.execute(&Lease::new()), Err(Error::Carrier));
        assert_eq!(bus.doorbells, 0);
        assert!(bus.stopped());
    }
}

#[test]
fn no_submission_on_configuration_or_ack_failure() {
    for reg in [0x808, 0x3b4, 0xe50, 0x301c, 0x5040, 0x2004, 0x4000] {
        let mut bus = Script::new(Fault::LostWrite(reg));
        assert_eq!(
            bus.execute(&Lease::new()),
            Err(Error::Readback),
            "reg {reg:x}"
        );
        assert_eq!(bus.doorbells, 0);
    }
    for reg in [0x3044, 0x5044] {
        let mut bus = Script::new(Fault::Freeze(reg, true));
        assert_eq!(bus.execute(&Lease::new()), Err(Error::Progress));
        assert!(bus.stopped() && bus.delays < 5100);
        assert_eq!(bus.doorbells, 0);
    }
}

#[test]
fn no_acceptance_on_error_or_wrong_slot() {
    for reg in [0x2004, 0x2008, 0x4004, 0x4008] {
        let mut bus = Script::new(Fault::BadAddress(reg));
        assert_eq!(bus.execute(&Lease::new()), Err(Error::Completion));
        assert!(!bus.invalidated);
    }
    for status in [
        0x3b6000, 0x3d6000, 0x003ce000, 0x3c4000, 0x3c2000, 0x3c6002, 0x3c6001, 0xffff6000,
    ] {
        let mut bus = Script::new(Fault::Status(status));
        assert_eq!(bus.execute(&Lease::new()), Err(Error::Completion));
        assert!(!bus.invalidated);
    }
    for i in [0, 13, 14, 59] {
        let mut bus = Script::new(Fault::Payload(i));
        assert_eq!(bus.execute(&Lease::new()), Err(Error::Frame));
        assert!(bus.invalidated);
    }
}

#[test]
fn reject_stale_extra_late_and_uncleared_completions() {
    for (fault, error) in [
        (Fault::Stale, Error::Progress),
        (Fault::Extra, Error::Progress),
        (Fault::Late, Error::Completion),
        (Fault::Dirty, Error::Scrub),
    ] {
        let mut bus = Script::new(fault);
        assert_eq!(bus.execute(&Lease::new()), Err(error));
        assert_eq!((bus.doorbells, bus.published, bus.scrubs), (1, 2, 2));
        assert!(bus.delays < 5100);
    }
}

#[test]
fn failed_stop_blocks_scrubbing_even_after_status_recovers() {
    for fault in [
        Fault::Timer,
        Fault::Freeze(0x3044, false),
        Fault::Freeze(0x5044, false),
    ] {
        let mut bus = Script::new(fault);
        let lease = Lease::new();
        assert_eq!(bus.execute(&lease), Err(Error::Stop));
        assert_eq!(bus.stops, [0x5044, 0x3044]);
        assert_eq!((bus.scrubs, bus.published, bus.invalidated), (1, 1, false));
        assert!(bus.delays < 5100);
        bus.regs[0x3048 / 4] = 0x20001;
        bus.regs[0x5048 / 4] = 0x20001;
        assert!(!lease.stop(&mut bus));
    }
}

#[test]
fn forced_stop_disables_both_engines_and_rechecks_later_activity() {
    for (rx, tx) in [(0, 0), (0x20001, 0), (0x20001, 0x20001)] {
        let mut bus = Script::new(Fault::None);
        let lease = Lease::new();
        lease.0.store(OWNED, Ordering::Release);
        bus.regs[0x808 / 4] = 0x800b;
        for (reg, value) in [(0x3044, rx), (0x5044, tx)] {
            bus.regs[reg / 4] = value;
            bus.regs[(reg + 4) / 4] = 0x20001 ^ value;
        }
        assert!(lease.stop(&mut bus));
        assert!(bus.stopped());
        assert_eq!(bus.stops, [0x5044, 0x3044]);
        bus.regs[0x5044 / 4] = 1;
        assert!(!lease.stop(&mut bus));
        assert!(!lease.stop(&mut bus));
    }
}
