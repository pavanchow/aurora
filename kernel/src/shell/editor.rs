//! UART line editor: cursor movement, in-place editing and history recall.

use alloc::string::String;
use alloc::vec::Vec;

use crate::history::History;
use crate::sync::SpinLock;
use crate::{print, println, uart};

pub(super) const PROMPT: &str = "aurora> ";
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
pub(super) fn read_line(history: &SpinLock<History>) -> String {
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
                            let history = history.lock();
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
                        b'B' => {
                            let history = history.lock();
                            match hist_idx {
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
                            }
                        }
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

/// Read a secret value without echoing it. Backspace is honoured, but there is
/// no history, cursor redraw, or terminal echo of the value. Used by the
/// `vault put <key>` form so Docker/host serial logs do not capture plaintext.
pub(super) fn read_hidden() -> Vec<u8> {
    // Reserve the maximum once so the Vec never reallocates and leaves a
    // secret prefix in a freed heap chunk. Callers zero the final buffer.
    let mut buf: Vec<u8> = Vec::with_capacity(MAX_LINE);
    loop {
        let c = uart::getc();
        match c {
            b'\r' | b'\n' => {
                println!();
                break;
            }
            0x7f | 0x08 => {
                buf.pop();
            }
            c if (0x20..0x7f).contains(&c) && buf.len() < MAX_LINE => buf.push(c),
            _ => {}
        }
    }
    buf
}
