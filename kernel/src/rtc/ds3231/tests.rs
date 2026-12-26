use super::*;

const MIDNIGHT: [u8; SNAPSHOT] = [0, 0, 0, 7, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const JAN_2000: u64 = 946_684_800;

fn digits(n: u8) -> u8 {
    ((n / 10) << 4) | (n % 10)
}

#[test]
fn century_window_and_all_calendar_days() {
    let mut r = MIDNIGHT;
    for day in 0..36525 {
        let secs = JAN_2000 + 86400 * day;
        let date = crate::x509::DateTime::from_unix(secs).unwrap();
        r[6] = digits((date.year - 2000) as u8);
        r[5] = digits(date.month);
        r[4] = digits(date.day);
        r[3] = ((day + 6) % 7 + 1) as u8;
        assert_eq!(decode(r), Some(secs));
    }
    r[..7].copy_from_slice(&[0x59, 0x59, 0x23, 5, 0x31, 0x12, 0x99]);
    assert_eq!(decode(r), Some(4_102_444_799));
    r[..7].copy_from_slice(&[0, 0, 0, 6, 1, 0x81, 0]);
    assert_eq!(decode(r), None);
}

#[test]
fn hour_formats() {
    let mut r = MIDNIGHT;
    for hour in 0..24 {
        let pm = if hour >= 12 { 0x20 } else { 0 };
        for encoded in [digits(hour), 0x40 | pm | digits((hour + 11) % 12 + 1)] {
            r[2] = encoded;
            assert_eq!(decode(r), Some(JAN_2000 + u64::from(hour) * 3600));
        }
    }
}

#[test]
fn rejects_invalid_or_untrusted_snapshot() {
    for (i, value) in [
        (0, 0x1a),
        (0, 0x60),
        (1, 0x80),
        (2, 0x24),
        (2, 0x40),
        (2, 0x73),
        (2, 0xc1),
        (3, 0),
        (3, 6),
        (4, 0),
        (4, 0x32),
        (5, 0),
        (5, 0x13),
        (5, 0x81),
        (6, 0xff),
        (14, 0x80),
        (15, 0x80),
        (15, 0x10),
    ] {
        let mut r = MIDNIGHT;
        r[i] = value;
        assert_eq!(decode(r), None, "register {i} = {value}");
    }
    let mut r = MIDNIGHT;
    r[3..7].copy_from_slice(&[5, 0x29, 2, 1]);
    assert_eq!(decode(r), None);
    r[3..7].copy_from_slice(&[3, 0x29, 2, 0]);
    r[15] = 0x0f;
    assert_eq!(decode(r), Some(951_782_400));
}

#[derive(Default)]
struct Bus {
    status: std::collections::VecDeque<u32>,
    reads: usize,
    index: usize,
    writes: Vec<(usize, u32)>,
}

impl Controller for Bus {
    fn read(&mut self, offset: usize) -> u32 {
        self.reads += 1;
        match offset {
            STATUS => self.status.pop_front().unwrap_or(ACTIVE),
            FIFO => {
                self.index += 1;
                MIDNIGHT.get(self.index - 1).copied().unwrap_or(0) as u32
            }
            _ => panic!("unexpected read"),
        }
    }

    fn write(&mut self, offset: usize, value: u32) {
        self.writes.push((offset, value));
    }
}

fn latched_burst() -> Bus {
    let mut b = Bus::default();
    b.status.extend([0, ACTIVE, DONE]);
    b.status.extend([ACTIVE | RX_DATA; 15]);
    b.status.extend([DONE | RX_DATA, DONE]);
    b
}

#[test]
fn pointer_then_single_latched_burst() {
    let mut b = latched_burst();
    assert_eq!(sample(&mut b, 0), Some(JAN_2000));
    assert_eq!(sample(&mut latched_burst(), JAN_2000), Some(JAN_2000));
    assert_eq!(sample(&mut latched_burst(), JAN_2000 + 1), None);
    assert_eq!(b.index, 16);
    assert_eq!(
        b.writes
            .into_iter()
            .filter(|(off, _)| [ADDRESS, FIFO, LENGTH, CONTROL].contains(off))
            .collect::<Vec<_>>(),
        vec![
            (0, 16),
            (12, 0x68),
            (0, 0x8010),
            (8, 1),
            (16, 0),
            (0, 0x8080),
            (0, 0x8010),
            (8, 16),
            (0, 0x8081),
            (0, 16),
        ]
    );
}

#[test]
fn bounded_transport_failures() {
    for prefix in [
        vec![ACTIVE],
        vec![0],
        vec![0, 0x102],
        vec![0, DONE],
        vec![0, DONE, 0x202],
        vec![0, DONE, RX_DATA, DONE],
        vec![0, DONE, DONE],
    ] {
        let mut b = Bus {
            status: prefix.into(),
            ..Bus::default()
        };
        assert_eq!(sample(&mut b, JAN_2000), None);
        assert!(b.reads <= POLLS + 2);
        if b.reads == 1 {
            assert!(b.writes.is_empty());
        } else {
            assert!(b
                .writes
                .ends_with(&[(CONTROL, CLEAR), (STATUS, DONE | ERROR)]));
        }
    }
    let mut b = Bus::default();
    b.status.extend([0, DONE]);
    b.status.extend([RX_DATA; 17]);
    b.status.push_back(DONE);
    assert_eq!(sample(&mut b, 0), None);
}
