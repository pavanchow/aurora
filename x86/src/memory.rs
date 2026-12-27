//! One guarded session stack and a disjoint terminal stack. No frame allocator.
use core::{ptr, slice};

pub const PAGE: usize = 4096;
pub const STACK_PAGES: usize = 64;
pub const MAP_PAGES: usize = 32;
pub const CLEANUP_PAGES: usize = 8;
const TABLE_PAGES: usize = 16;
const TABLE_START: usize = STACK_PAGES + CLEANUP_PAGES + 5;
pub const PAGES: usize = TABLE_START + TABLE_PAGES + MAP_PAGES;
const NX: u64 = 1 << 63;
const WRITE: u64 = 2;
const RW: u64 = WRITE | NX;

pub struct Layout {
    pub start: usize,
}
impl Layout {
    pub fn stack(&self) -> usize {
        self.start + PAGE
    }
    pub fn stack_top(&self) -> usize {
        self.stack() + STACK_PAGES * PAGE
    }
    pub fn clean_top(&self) -> usize {
        self.stack_top() + (CLEANUP_PAGES + 1) * PAGE
    }
    pub fn descriptors(&self) -> usize {
        self.clean_top() + PAGE
    }
    pub fn root(&self) -> usize {
        self.start + TABLE_START * PAGE
    }
    pub fn map(&self) -> usize {
        self.root() + TABLE_PAGES * PAGE
    }

    pub unsafe fn prepare(start: usize, base: usize, size: usize) -> Option<Self> {
        if start < PAGE
            || !start.is_multiple_of(PAGE)
            || start.checked_add(PAGES * PAGE)? > 1 << 32
            || base < PAGE
            || !base.is_multiple_of(PAGE)
            || !(PAGE..=2 << 20).contains(&size)
            || base.checked_add(size)? > 1 << 32
        {
            return None;
        }
        if start < base + size && base < start + PAGES * PAGE {
            return None;
        }
        let l = Self { start };
        ptr::write_bytes(start as *mut u8, 0, PAGES * PAGE);
        let mut tables = Tables {
            root: l.root(),
            next: l.root() + PAGE,
        };
        let image = slice::from_raw_parts(base as *const u8, size);
        map_sections(image, |offset, flags| tables.page(base + offset, flags))?;
        for page in (l.stack()..l.stack_top())
            .chain(l.stack_top() + PAGE..l.clean_top())
            .step_by(PAGE)
        {
            tables.page(page, RW)?;
        }
        for page in (l.descriptors()..l.map()).step_by(PAGE) {
            tables.page(page, RW)?;
        }
        tables.page(0xfed40000, RW | 0x18)?;
        Some(l)
    }

    pub unsafe fn covered(&self, size: usize, stride: usize, version: u32) -> bool {
        if size > MAP_PAGES * PAGE || stride < 40 || version != 1 || !size.is_multiple_of(stride) {
            return false;
        }
        let map = slice::from_raw_parts(self.map() as *const u8, size);
        map.chunks_exact(stride).any(|d| {
            let kind = u32::from_le_bytes(d[..4].try_into().unwrap());
            let start = usize::from_le_bytes(d[8..16].try_into().unwrap());
            let count = usize::from_le_bytes(d[24..32].try_into().unwrap());
            kind == 2
                && start <= self.start
                && count
                    .checked_mul(PAGE)
                    .and_then(|n| start.checked_add(n))
                    .is_some_and(|end| end >= self.start + PAGES * PAGE)
        })
    }
}

struct Tables {
    root: usize,
    next: usize,
}
impl Tables {
    unsafe fn page(&mut self, addr: usize, flags: u64) -> Option<()> {
        let mut current = self.root;
        for shift in [39, 30, 21, 12] {
            let entry = &mut *((current as *mut u64).add((addr >> shift) & 511));
            if shift == 12 {
                if *entry != 0 {
                    return None;
                }
                *entry = addr as u64 | flags | 1;
                return Some(());
            }
            if *entry == 0 {
                if self.next >= self.root + TABLE_PAGES * PAGE {
                    return None;
                }
                *entry = self.next as u64 | 3;
                self.next += PAGE;
            }
            current = *entry as usize & !(PAGE - 1);
        }
        None
    }
}

// Read the firmware-loaded PE headers, mapping whole sections with their signed permissions.
fn map_sections(img: &[u8], mut map: impl FnMut(usize, u64) -> Option<()>) -> Option<()> {
    let word = |at| Some(u32::from_le_bytes(img.get(at..at + 4)?.try_into().ok()?));
    let pe = word(60)? as usize;
    if !img.starts_with(b"MZ") || word(pe)? != 0x4550 || word(pe + 4)? & 0xffff != 0x8664 {
        return None;
    }
    let sections = word(pe + 4)? >> 16;
    let optional = word(pe + 20)? & 0xffff;
    if optional != 240 || word(pe + 80)? as usize != img.len() {
        return None;
    }
    let start = pe + 24 + optional as usize;
    if word(pe + 24)? & 0xffff != 0x20b || word(pe + 56)? != PAGE as u32 || sections == 0 {
        return None;
    }
    let mut entry_mapped = false;
    let entry = word(pe + 40)? as usize;
    let mut last_end = PAGE;
    for n in 0..sections as usize {
        let sec = start + n * 40;
        let size = word(sec + 8)? as usize;
        let offset = word(sec + 12)? as usize;
        let perms = word(sec + 36)?;
        let flags = match (perms >> 29) & 5 {
            0 => NX,
            1 => 0,
            4 => RW,
            _ => return None,
        };
        if !offset.is_multiple_of(PAGE)
            || offset < last_end
            || size == 0
            || perms & (1 << 30) == 0
            || offset.checked_add(size)? > img.len()
        {
            return None;
        }
        last_end = offset + size;
        entry_mapped |= flags == 0 && (offset..last_end).contains(&entry);
        for page in (offset..offset + size).step_by(PAGE) {
            map(page, flags)?;
        }
    }
    entry_mapped.then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(img: &mut [u8], offset: usize, word: u32) {
        img[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
    }

    #[test]
    fn require_bounded_disjoint_sections_and_rx_entry() {
        let mut img = vec![0; 3 * PAGE];
        let pe = 64;
        let sec = pe + 24 + 240;
        for (at, val) in [
            (0, 0x5a4d),
            (60, pe as u32),
            (pe, 0x4550),
            (pe + 4, 0x28664),
            (pe + 20, 240),
            (pe + 24, 0x20b),
            (pe + 40, 4096),
            (pe + 56, 4096),
            (pe + 80, 12288),
            (sec + 8, 200),
            (sec + 12, 4096),
            (sec + 36, 0x60000020),
            (sec + 48, 50),
            (sec + 52, 8192),
            (sec + 76, 0xc0000040),
        ] {
            set(&mut img, at, val);
        }
        let mut mappings = vec![];
        map_sections(&img, |p, f| Some(mappings.push((p, f)))).unwrap();
        assert_eq!(mappings, [(PAGE, 0), (PAGE * 2, RW)]);
        for (at, val) in [
            (60, u32::MAX),
            (pe + 40, 8192),
            (sec + 12, 4097),
            (sec + 36, 0xe0000020),
            (sec + 48, 4097),
            (sec + 52, 4096),
            (sec + 76, 0),
        ] {
            let mut bad = img.clone();
            set(&mut bad, at, val);
            assert!(map_sections(&bad, |_, _| Some(())).is_none());
        }
        assert!(map_sections(&img[..sec], |_, _| Some(())).is_none());
    }
}
