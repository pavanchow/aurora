//! Bounded, scrubbable shell command history.
//!
//! The history used to be a `Vec<String>` on the kernel heap. That meant a
//! command like `vault put api-key s3cr3t` survived an ordinary `wipe` as a
//! plaintext heap allocation. This ring lives inline in static storage and
//! clears every byte with volatile stores when an entry is evicted or the
//! session ends. It is mounted verbatim in the host `logic` crate for tests.

use crate::zeroize;

/// Number of most-recent command lines kept for recall.
pub const HISTORY_CAP: usize = 128;

/// Longest command line stored in history. The line reader has its own larger
/// cap; history deliberately keeps a small fixed amount.
pub const HISTORY_MAX_LINE: usize = 256;

/// True for the inline vault-put form only (`vault put <key> <value>`), allowing
/// any whitespace. The dispatch uses `split_whitespace`, so a single-space prefix
/// check would let `vault  put key secret` bypass history redaction.
pub fn is_vault_put_inline(line: &str) -> bool {
    let mut words = line.split_whitespace();
    matches!(
        (words.next(), words.next(), words.next(), words.next()),
        (Some("vault"), Some("put"), Some(_), Some(_))
    )
}

#[derive(Clone, Copy)]
struct Entry {
    bytes: [u8; HISTORY_MAX_LINE],
    len: usize,
}

const EMPTY_ENTRY: Entry = Entry {
    bytes: [0; HISTORY_MAX_LINE],
    len: 0,
};

/// A fixed ring of recent command lines, oldest first.
pub struct History {
    entries: [Entry; HISTORY_CAP],
    head: usize,
    len: usize,
}

impl History {
    pub const fn new() -> Self {
        Self {
            entries: [EMPTY_ENTRY; HISTORY_CAP],
            head: 0,
            len: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The `index`-th retained line, oldest first.
    pub fn get(&self, index: usize) -> Option<&str> {
        if index >= self.len {
            return None;
        }
        let entry = &self.entries[(self.head + index) % HISTORY_CAP];
        core::str::from_utf8(&entry.bytes[..entry.len]).ok()
    }

    /// Record a command line. Blank lines and an immediate repeat of the last
    /// line are ignored. Truncation is UTF-8 safe, and an evicted slot is
    /// zeroed immediately so its old text no longer sits in RAM.
    pub fn remember(&mut self, line: &str) {
        let line = line.trim();
        if line.is_empty() {
            return;
        }
        let stored = truncate(line, HISTORY_MAX_LINE);
        if self.get(self.len.saturating_sub(1)) == Some(stored) {
            return;
        }
        if self.len >= HISTORY_CAP {
            zeroize::bytes(&mut self.entries[self.head].bytes);
            self.entries[self.head].len = 0;
            self.head = (self.head + 1) % HISTORY_CAP;
            self.len -= 1;
        }
        let slot = &mut self.entries[(self.head + self.len) % HISTORY_CAP];
        zeroize::bytes(&mut slot.bytes);
        let bytes = stored.as_bytes();
        slot.bytes[..bytes.len()].copy_from_slice(bytes);
        slot.len = bytes.len();
        self.len += 1;
    }

    /// Zero every retained command and reset the ring. Volatile stores make this
    /// a real scrub even though the structure is immediately reused.
    pub fn clear_scrubbed(&mut self) {
        for entry in self.entries.iter_mut() {
            zeroize::bytes(&mut entry.bytes);
            entry.len = 0;
        }
        self.head = 0;
        self.len = 0;
    }

    /// Count occurrences of a raw byte pattern in the ring's backing bytes.
    /// Used by the post-wipe residue scanner; all slots, not just live entries,
    /// are examined so an evicted/cleared line cannot hide there.
    pub fn count_bytes(&self, needle: &[u8]) -> u64 {
        if needle.is_empty() {
            return 0;
        }
        let mut count = 0;
        for entry in self.entries.iter() {
            if entry.bytes.len() < needle.len() {
                continue;
            }
            let mut i = 0;
            while i + needle.len() <= entry.bytes.len() {
                if &entry.bytes[i..i + needle.len()] == needle {
                    count += 1;
                    i += needle.len();
                } else {
                    i += 1;
                }
            }
        }
        count
    }
}

impl Default for History {
    fn default() -> Self {
        History::new()
    }
}

/// Borrow the leading `max` bytes of `s`, backing off to the previous UTF-8
/// character boundary so the slice is always valid.
fn truncate(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(h: &History) -> alloc::vec::Vec<&str> {
        (0..h.len()).map(|i| h.get(i).unwrap()).collect()
    }

    #[test]
    fn keeps_recent_lines_in_order() {
        let mut h = History::new();
        h.remember("one");
        h.remember("two");
        h.remember("three");
        assert_eq!(texts(&h), ["one", "two", "three"]);
    }

    #[test]
    fn ignores_blank_and_consecutive_duplicates() {
        let mut h = History::new();
        h.remember("ls");
        h.remember("   ");
        h.remember("ls");
        h.remember("ls");
        h.remember("ps");
        assert_eq!(texts(&h), ["ls", "ps"]);
    }

    #[test]
    fn trims_before_storing() {
        let mut h = History::new();
        h.remember("  echo hi  ");
        assert_eq!(h.get(0), Some("echo hi"));
    }

    #[test]
    fn caps_entry_count_and_drops_oldest() {
        let mut h = History::new();
        for i in 0..(HISTORY_CAP + 50) {
            let line = alloc::format!("cmd{}", i);
            h.remember(&line);
        }
        assert_eq!(h.len(), HISTORY_CAP);
        assert_eq!(h.get(0), Some("cmd50"));
        assert_eq!(
            h.get(HISTORY_CAP - 1),
            Some(alloc::format!("cmd{}", HISTORY_CAP + 49).as_str())
        );
    }

    #[test]
    fn flood_of_distinct_lines_stays_bounded() {
        let mut h = History::new();
        let big = "x".repeat(200);
        for i in 0..30_000 {
            let mut line = big.clone();
            line.push_str(&i.to_string());
            h.remember(&line);
        }
        assert_eq!(h.len(), HISTORY_CAP);
        let held: usize = (0..h.len()).map(|i| h.get(i).unwrap().len()).sum();
        assert!(held <= HISTORY_CAP * HISTORY_MAX_LINE);
    }

    #[test]
    fn caps_each_stored_line_length() {
        let mut h = History::new();
        let long = "y".repeat(HISTORY_MAX_LINE * 4);
        h.remember(&long);
        assert_eq!(h.get(0).unwrap().len(), HISTORY_MAX_LINE);
    }

    #[test]
    fn truncation_backs_off_to_a_char_boundary() {
        let mut h = History::new();
        let long = "e\u{0301}".repeat(HISTORY_MAX_LINE); // 3 bytes per repetition
        h.remember(&long);
        let stored = h.get(0).unwrap();
        assert!(stored.len() <= HISTORY_MAX_LINE);
        assert!(long.starts_with(stored));
    }

    #[test]
    fn clear_scrubs_the_backing_bytes() {
        let mut h = History::new();
        h.remember("vault put api-key super-secret-value");
        assert!(h.get(0).unwrap().contains("super-secret-value"));
        h.clear_scrubbed();
        assert_eq!(h.len(), 0);
        assert!(h
            .entries
            .iter()
            .all(|e| e.len == 0 && e.bytes.iter().all(|&b| b == 0)));
    }

    #[test]
    fn whitespace_does_not_bypass_vault_history_redaction() {
        assert!(is_vault_put_inline("vault put api-key super-secret-value"));
        assert!(is_vault_put_inline("  vault   put   api-key   super-secret-value"));
        assert!(is_vault_put_inline("vault\tput\tapi-key\tsecret"));
        assert!(!is_vault_put_inline("vault put api-key"));
        assert!(!is_vault_put_inline("echo vault put x y"));
    }

}
