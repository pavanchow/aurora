use super::*;

#[derive(Default)]
struct Mock {
    data: [u16; 5],
    cmd: u32,
    starts: usize,
    polls: usize,
    fail: u32,
    dma: Option<(usize, usize)>,
}

impl Mock {
    fn connected() -> Self {
        Self {
            data: [0x600d, 0x84a2, 0x1140, 0x7909, 0x792d],
            ..Self::default()
        }
    }
}

impl Bus for Mock {
    fn read(&mut self, offset: usize) -> u32 {
        match offset {
            0x3044 | 0x5044 => u32::from(self.dma == Some((offset, self.starts))),
            0xe14 => {
                self.polls += 1;
                self.cmd
            }
            _ => panic!("unexpected register"),
        }
    }

    fn command(&mut self, value: u32) {
        let reg = [2, 3, 0, 1, 1][self.starts];
        let read = 0x0820_0000 | reg << 16;
        if value == read {
            self.cmd = value;
        } else {
            assert_eq!(value, read | 0x2000_0000);
            assert_eq!(self.cmd, read);
            self.cmd = read | u32::from(self.data[self.starts]) | self.fail;
            self.starts += 1;
        }
    }
}

#[test]
fn second_status_controls_carrier() {
    let mut bus = Mock::connected();
    assert_eq!(probe(&mut bus, 0x0600_0000), Ok(0x600d84a2));
    assert_eq!(bus.starts, 5);
    bus = Mock::connected();
    bus.data.swap(3, 4);
    assert_eq!(probe(&mut bus, 0x0600_0000), Err(Failure::NoCarrier));
    bus = Mock::connected();
    bus.data[4] &= !0x20;
    assert_eq!(probe(&mut bus, 0x0600_0000), Err(Failure::Negotiating));
}

#[test]
fn dma_prevents_or_invalidates_measurement() {
    for register in [0x3044, 0x5044] {
        for stage in [0, 5] {
            let mut bus = Mock::connected();
            bus.dma = Some((register, stage));
            assert_eq!(probe(&mut bus, 0x0600_0000), Err(Failure::DmaEnabled));
            assert_eq!(bus.starts, stage);
        }
    }
}

#[test]
fn bounded_before_and_after_start() {
    let mut bus = Mock::connected();
    bus.cmd = 1 << 29;
    assert_eq!(probe(&mut bus, 0x0600_0000), Err(Failure::Timeout));
    assert_eq!((bus.polls, bus.starts), (100_000, 0));
    bus = Mock::connected();
    bus.fail = 1 << 29;
    assert_eq!(probe(&mut bus, 0x0600_0000), Err(Failure::Timeout));
    assert_eq!((bus.polls, bus.starts), (100_002, 1));
}

#[test]
fn reject_failure_stale_reply_and_wrong_device() {
    let mut bus = Mock::connected();
    assert_eq!(probe(&mut bus, 0x0500_0000), Err(Failure::Revision));
    assert_eq!(bus.starts, 0);
    for fault in [1 << 28, 1 << 16] {
        let mut bus = Mock::connected();
        bus.fail = fault;
        assert_eq!(probe(&mut bus, 0x0600_0000), Err(Failure::ReadFailed));
        assert_eq!(bus.starts, 1);
    }
    for id in [0, 0xffff, 0x84b2] {
        let mut bus = Mock::connected();
        bus.data[1] = id;
        assert_eq!(probe(&mut bus, 0x0600_0000), Err(Failure::UnknownPhy));
        assert_eq!(bus.starts, 2);
    }
}

#[test]
fn reject_bad_control_and_status() {
    for ctrl in [0, 0x9000, 0x5000, 0x1800, 0x1400, 0x1200] {
        let mut bus = Mock::connected();
        bus.data[2] = ctrl;
        assert_eq!(probe(&mut bus, 0x0600_0000), Err(Failure::InvalidControl));
    }
    for sample in [3, 4] {
        for status in [0, 0xffff, 0x793d, 0x792f] {
            let mut bus = Mock::connected();
            bus.data[sample] = status;
            assert_eq!(probe(&mut bus, 0x0600_0000), Err(Failure::InvalidStatus));
        }
    }
}
