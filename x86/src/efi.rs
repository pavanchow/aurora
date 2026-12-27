//! Minimal x64 UEFI boot services. All borrowed firmware data expires at handoff.
use crate::memory::{self, Layout, PAGE};
use core::{mem::transmute, ptr};

type Handle = *mut ();
type Status = usize;
const INVALID: Status = (1 << 63) | 2;
const ERROR: Status = (1 << 63) | 1;

#[repr(C)]
struct System {
    header_and_consoles: [usize; 11],
    runtime: *const Runtime,
    boot: *const Boot,
}

#[repr(C)]
struct Runtime {
    before_get_variable: [usize; 9],
    get: unsafe extern "efiapi" fn(*const u16, *const u32, *mut u32, *mut usize, *mut u8) -> Status,
}

#[repr(C)]
struct Boot {
    header: [usize; 3],
    methods: [usize; 30],
}

#[repr(C)]
struct Loaded {
    header: [usize; 8],
    base: usize,
    size: usize,
}

const GLOBAL: [u32; 4] = [0x8be4df61, 0x11d293ca, 0xe0000daa, 0x8c2b0398];
const LOADED: [u32; 4] = [0x5b1b31a1, 0x11d29562, 0xa0003f8e, 0x3b7269c9];

impl Runtime {
    fn flag(&self, name: &str, expected: u8) -> bool {
        let mut wide = [0; 16];
        for (slot, b) in wide.iter_mut().zip(name.bytes()) {
            *slot = b as u16;
        }
        let mut value = 255;
        let mut size = 1;
        let status = unsafe {
            (self.get)(
                wide.as_ptr(),
                GLOBAL.as_ptr(),
                ptr::null_mut(),
                &mut size,
                &mut value,
            )
        };
        status == 0 && size == 1 && value == expected
    }
}

impl Boot {
    unsafe fn layout(&self, image: Handle) -> Option<Layout> {
        let query: unsafe extern "efiapi" fn(Handle, *const u32, *mut *const Loaded) -> Status =
            transmute(self.methods[16]);
        let mut info = ptr::null();
        if query(image, LOADED.as_ptr(), &mut info) != 0 {
            return None;
        }
        let loaded = info.as_ref()?;
        let alloc: unsafe extern "efiapi" fn(u32, u32, usize, *mut usize) -> Status =
            transmute(self.methods[2]);
        let mut start = 0xffff_ffff;
        if alloc(1, 2, memory::PAGES, &mut start) != 0 {
            return None;
        }
        Layout::prepare(start, loaded.base, loaded.size)
    }

    unsafe fn leave(&self, image: Handle, layout: Layout) -> ! {
        type Map = unsafe extern "efiapi" fn(
            *mut usize,
            usize,
            *mut usize,
            *mut usize,
            *mut u32,
        ) -> Status;
        let get_map: Map = transmute(self.methods[4]);
        let exit: unsafe extern "efiapi" fn(Handle, usize) -> Status = transmute(self.methods[26]);
        for _ in 0..3 {
            let (mut key, mut stride, mut version) = (0, 0, 0);
            let mut size = memory::MAP_PAGES * PAGE;
            if get_map(&mut size, layout.map(), &mut key, &mut stride, &mut version) != 0
                || !layout.covered(size, stride, version)
            {
                break;
            }
            match exit(image, key) {
                0 => crate::machine::enter(layout),
                INVALID => continue,
                _ => break,
            }
        }
        crate::serial::line("EBS-FAILED");
        crate::serial::exit(9)
    }
}

#[no_mangle]
unsafe extern "efiapi" fn efi_main(image: Handle, system: *const System) -> Status {
    if !crate::machine::emulator() {
        return ERROR;
    }
    crate::serial::init();
    let Some(st) = system.as_ref() else {
        return INVALID;
    };
    let runtime = &*st.runtime;
    if !runtime.flag("SecureBoot", 1) || !runtime.flag("SetupMode", 0) {
        crate::serial::line("SECURE-BOOT-REQUIRED");
        crate::serial::exit(8)
    }
    crate::serial::line("AURORA-X64 EFI");
    let bs = &*st.boot;
    let Some(layout) = bs.layout(image) else {
        crate::serial::line("LAYOUT-FAILED");
        crate::serial::exit(9)
    };
    bs.leave(image, layout)
}
