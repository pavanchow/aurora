//! Borrowed UEFI services for the lifetime of this application only.
use core::{mem, ptr};

pub type Handle = *mut ();
pub type Status = usize;
pub const INVALID: Status = (1 << 63) | 2;
pub const DEVICE: Status = (1 << 63) | 7;
pub const SECURITY: Status = (1 << 63) | 26;
pub const ABORTED: Status = (1 << 63) | 21;
const GLOBAL: [u32; 4] = [0x8be4df61, 0x11d293ca, 0xe0000daa, 0x8c2b0398];

#[repr(C)]
pub struct System {
    header_and_input: [usize; 8],
    console: *mut (),
    stderr: [usize; 2],
    runtime: *const Runtime,
    boot: *const Boot,
}

#[repr(C)]
struct Runtime {
    before_get: [usize; 9],
    get: Option<GetVariable>,
}

#[repr(C)]
struct Boot {
    header: [usize; 3],
    slots: [usize; 38],
}

pub type Exit = unsafe extern "efiapi" fn(Handle, Status, usize, *const u16) -> Status;
type GetVariable =
    unsafe extern "efiapi" fn(*const u16, *const u32, *mut u32, *mut usize, *mut u8) -> Status;
type Stall = unsafe extern "efiapi" fn(usize) -> Status;
type Locate = unsafe extern "efiapi" fn(*const u32, *mut (), *mut *mut ()) -> Status;
type Write = unsafe extern "efiapi" fn(*mut (), *const u16) -> Status;

pub struct Firmware {
    console: *mut (),
    write: Write,
    stall: Stall,
    locate: Locate,
    get: GetVariable,
    pub exit: Exit,
}

impl Firmware {
    pub unsafe fn from_system(table: *const System) -> Option<Self> {
        let s = table.as_ref()?;
        let boot = s.boot.as_ref()?;
        let runtime = s.runtime.as_ref()?;
        if s.console.is_null() || [24, 28, 37].iter().any(|&i| boot.slots[i] == 0) {
            return None;
        }
        let write = s.console.cast::<usize>().add(1).read();
        if write == 0 {
            return None;
        }
        Some(Self {
            console: s.console,
            write: mem::transmute::<usize, Write>(write),
            stall: mem::transmute::<usize, Stall>(boot.slots[28]),
            locate: mem::transmute::<usize, Locate>(boot.slots[37]),
            exit: mem::transmute::<usize, Exit>(boot.slots[24]),
            get: runtime.get?,
        })
    }

    fn flag(&self, name: &str, expected: u8) -> bool {
        let mut wide = [0u16; 16];
        for (unit, byte) in wide.iter_mut().zip(name.bytes()) {
            *unit = byte.into();
        }
        let (mut size, mut value) = (1, 255);
        let rc = unsafe {
            (self.get)(
                wide.as_ptr(),
                GLOBAL.as_ptr(),
                ptr::null_mut(),
                &mut size,
                &mut value,
            )
        };
        rc == 0 && size == 1 && value == expected
    }

    pub fn secure(&self) -> bool {
        self.flag("SecureBoot", 1) && self.flag("SetupMode", 0)
    }

    pub fn pcrs(&self) -> Result<[[u8; 32]; 4], &'static str> {
        let mut tcg = ptr::null_mut();
        let rc = unsafe { (self.locate)(crate::tcg::GUID.as_ptr(), ptr::null_mut(), &mut tcg) };
        if rc != 0 || tcg.is_null() {
            return Err("NO-TCG2");
        }
        unsafe { crate::tcg::read(tcg) }
    }

    pub fn line(&self, text: &str) -> Result<(), &'static str> {
        self.field(text, &[])
    }

    pub fn field(&self, label: &str, data: &[u8]) -> Result<(), &'static str> {
        const HEX: &[u8] = b"0123456789abcdef";
        let mut wide = [0u16; 81];
        if label.len() + 2 * data.len() > 78 {
            return Err("DISPLAY");
        }
        let digits = data
            .iter()
            .flat_map(|&x| [HEX[(x >> 4) as usize], HEX[(x & 15) as usize]]);
        for (unit, b) in wide
            .iter_mut()
            .zip(label.bytes().chain(digits).chain(*b"\r\n"))
        {
            *unit = b.into();
        }
        if unsafe { (self.write)(self.console, wide.as_ptr()) } != 0 {
            return Err("DISPLAY");
        }
        Ok(())
    }

    pub fn pause(&self, seconds: usize) -> Result<(), &'static str> {
        if unsafe { (self.stall)(seconds * 1_000_000) } != 0 {
            return Err("TIMER");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    thread_local! {static FLAGS:Cell<(u8,u8,Status,usize)>=const { Cell::new((1,0,0,1)) };}
    unsafe extern "efiapi" fn get(
        name: *const u16,
        id: *const u32,
        _: *mut u32,
        size: *mut usize,
        value: *mut u8,
    ) -> Status {
        if id.cast::<[u32; 4]>().read() != GLOBAL || size.read() != 1 {
            return INVALID;
        }
        let (secure, setup, status, n) = FLAGS.get();
        let buf = core::slice::from_raw_parts(name, 16);
        let end = buf.iter().position(|&v| v == 0).unwrap();
        match String::from_utf16(&buf[..end]).unwrap().as_str() {
            "SecureBoot" => value.write(secure),
            "SetupMode" => value.write(setup),
            _ => return INVALID,
        }
        size.write(n);
        status
    }
    unsafe extern "efiapi" fn out(_: Handle, _: *const u16) -> Status {
        0
    }
    unsafe extern "efiapi" fn locate(_: *const u32, _: Handle, _: *mut Handle) -> Status {
        DEVICE
    }
    unsafe extern "efiapi" fn exit(_: Handle, rc: Status, _: usize, _: *const u16) -> Status {
        rc
    }
    unsafe extern "efiapi" fn stall(_: usize) -> Status {
        0
    }

    #[test]
    fn secure_requires_exact_firmware_flags() {
        let fw = Firmware {
            console: ptr::null_mut(),
            write: out,
            stall,
            locate,
            get,
            exit,
        };
        assert!(fw.secure());
        for bad in [
            (0, 0, 0, 1),
            (2, 0, 0, 1),
            (1, 1, 0, 1),
            (1, 0, DEVICE, 1),
            (1, 0, 0, 0),
            (1, 0, 0, 2),
        ] {
            FLAGS.set(bad);
            assert!(!fw.secure());
        }
        assert_eq!(fw.pcrs(), Err("NO-TCG2"));
        assert_eq!(
            unsafe { (fw.exit)(ptr::null_mut(), ABORTED, 0, ptr::null()) },
            0x8000_0000_0000_0015
        );
    }

    #[test]
    fn missing_service_is_refused() {
        let runtime = Runtime {
            before_get: [0; 9],
            get: None,
        };
        let mut boot = Boot {
            header: [0; 3],
            slots: [0; 38],
        };
        boot.slots[24] = exit as Exit as usize;
        boot.slots[28] = stall as Stall as usize;
        boot.slots[37] = locate as Locate as usize;
        let mut console = [0, out as Write as usize];
        let mut table = System {
            header_and_input: [0; 8],
            console: console.as_mut_ptr().cast(),
            stderr: [0; 2],
            runtime: &runtime,
            boot: &boot,
        };
        assert!(unsafe { Firmware::from_system(&table) }.is_none());
        let normal = Runtime {
            before_get: [0; 9],
            get: Some(get),
        };
        table.runtime = &normal;
        assert!(unsafe { Firmware::from_system(&table) }.is_some());
        boot.slots[37] = 0;
        table.boot = &boot;
        assert!(unsafe { Firmware::from_system(&table) }.is_none());
        assert!(unsafe { Firmware::from_system(ptr::null()) }.is_none());
    }
    #[test]
    fn x64_service_offsets() {
        assert_eq!(mem::offset_of!(System, console), 64);
        assert_eq!(mem::offset_of!(System, runtime), 88);
        assert_eq!(mem::offset_of!(System, boot), 96);
        assert_eq!(mem::offset_of!(Runtime, get), 72);
        assert_eq!(mem::offset_of!(Boot, slots), 24);
    }
}
