//! QEMU-only test parent. Let OVMF authenticate the child on the parent's volume.
#![no_std]
#![no_main]

use core::arch::{asm, x86_64::__cpuid};
use core::ptr;

type Handle = *mut ();
type Status = usize;
const INVALID: Status = (1 << 63) | 2;
const UNSUPPORTED: Status = (1 << 63) | 3;
const ACCESS_DENIED: Status = (1 << 63) | 15;
const SECURITY_VIOLATION: Status = (1 << 63) | 26;
const LOADED_IMAGE: [u32; 4] = [0x5b1b31a1, 0x11d29562, 0xa0003f8e, 0x3b7269c9];
const DEVICE_PATH: [u32; 4] = [0x09576e91, 0x11d26d3f, 0xa000398e, 0x3b7269c9];

#[repr(C)]
struct System {
    before_boot: [usize; 12],
    boot: *const Boot,
}

#[repr(C)]
struct LoadedImage {
    revision: u32,
    parent: Handle,
    system: *const System,
    device: Handle,
}

#[repr(C)]
struct Boot {
    header: [usize; 3],
    before_handle_protocol: [usize; 16],
    handle_protocol: unsafe extern "efiapi" fn(Handle, *const u32, *mut Handle) -> Status,
    before_load_image: [usize; 5],
    load_image:
        unsafe extern "efiapi" fn(u8, Handle, *const u8, *const u8, usize, *mut Handle) -> Status,
    start_image: unsafe extern "efiapi" fn(Handle, *mut usize, *mut *mut u16) -> Status,
}

impl Boot {
    unsafe fn protocol(&self, handle: Handle, id: &[u32; 4]) -> Result<Handle, Status> {
        if handle.is_null() {
            return Err(INVALID);
        }
        let mut interface = ptr::null_mut();
        let status = (self.handle_protocol)(handle, id.as_ptr(), &mut interface);
        if status != 0 {
            return Err(status);
        }
        if interface.is_null() {
            return Err(INVALID);
        }
        Ok(interface)
    }
}

const CHILD: &[u8] = b"\\EFI\\BOOT\\AURORA.EFI\0";
const FILE_LEN: usize = 4 + CHILD.len() * 2;
const END: [u8; 4] = [0x7f, 0xff, 4, 0];

// The firmware supplies a terminated device path, without a separate byte count.
unsafe fn append_child(device: *const u8, path: &mut [u8; 1024]) -> Result<(), Status> {
    let limit = path.len() - FILE_LEN - END.len();
    let mut offset = 0;
    loop {
        let node = device.add(offset);
        let header = node.cast::<[u8; 4]>().read();
        if header == END && offset != 0 {
            break;
        }
        let len = u16::from_le_bytes([header[2], header[3]]) as usize;
        if !(1..=5).contains(&header[0]) || header[..2] == [4, 4] || len < 4 || len > limit - offset
        {
            return Err(INVALID);
        }
        ptr::copy_nonoverlapping(node, path.as_mut_ptr().add(offset), len);
        offset += len;
    }
    let file = &mut path[offset..offset + FILE_LEN];
    file[..2].copy_from_slice(&[4, 4]);
    file[2..4].copy_from_slice(&(FILE_LEN as u16).to_le_bytes());
    for (pair, &byte) in file[4..].as_chunks_mut::<2>().0.iter_mut().zip(CHILD) {
        *pair = u16::from(byte).to_le_bytes();
    }
    offset += FILE_LEN;
    path[offset..offset + END.len()].copy_from_slice(&END);
    Ok(())
}

fn serial(bytes: &[u8]) {
    for &byte in bytes {
        for _ in 0..100_000 {
            let ready: u8;
            unsafe {
                asm!("in al, dx", in("dx") 0x3fdu16, out("al") ready, options(nostack, nomem));
                if ready & 32 != 0 {
                    asm!("out dx, al", in("dx") 0x3f8u16, in("al") byte, options(nostack, nomem));
                    break;
                }
            }
            core::hint::spin_loop();
        }
    }
}

fn finish(label: &[u8], status: Status, code: u32) -> ! {
    serial(label);
    if status != 0 {
        serial(b" 0x");
        for shift in (0..16).rev() {
            serial(&[b"0123456789abcdef"[(status >> (4 * shift)) & 15]]);
        }
    }
    serial(b"\r\n");
    unsafe {
        asm!("out dx, eax", in("dx") 0xf4u16, in("eax") code, options(nostack, nomem));
    }
    loop {
        core::hint::spin_loop();
    }
}

unsafe fn run(image: Handle, system: *const System) -> Result<Status, Status> {
    let boot = system
        .as_ref()
        .ok_or(INVALID)?
        .boot
        .as_ref()
        .ok_or(INVALID)?;
    let loaded = boot.protocol(image, &LOADED_IMAGE)?.cast::<LoadedImage>();
    let device = boot.protocol((*loaded).device, &DEVICE_PATH)?;
    let mut path = [0; 1024];
    append_child(device.cast(), &mut path)?;

    let mut child = ptr::null_mut();
    let status = (boot.load_image)(0, image, path.as_ptr(), ptr::null(), 0, &mut child);
    match status {
        ACCESS_DENIED if child.is_null() => finish(b"PARENT LOAD EFI_ACCESS_DENIED", status, 17),
        SECURITY_VIOLATION if !child.is_null() => {
            finish(b"PARENT LOAD EFI_SECURITY_VIOLATION", status, 17)
        }
        0 if child.is_null() => finish(b"PARENT LOAD FAILED", INVALID, 19),
        0 => serial(b"PARENT LOADED\r\n"),
        _ => finish(b"PARENT LOAD FAILED", status, 19),
    }
    serial(b"PARENT START\r\n");
    Ok((boot.start_image)(child, ptr::null_mut(), ptr::null_mut()))
}

#[no_mangle]
unsafe extern "efiapi" fn efi_main(image: Handle, system: *const System) -> Status {
    let id = __cpuid(0x40000000);
    if (id.ebx, id.ecx, id.edx) != (0x54474354, 0x43544743, 0x47435447) {
        return UNSUPPORTED;
    }
    serial(b"PARENT BEGIN\r\n");
    match run(image, system) {
        Err(status) => finish(b"PARENT SETUP FAILED", status, 20),
        Ok(0) => finish(b"PARENT RETURN EFI_SUCCESS", 0, 16),
        Ok(status) => finish(b"PARENT RETURN", status, 18),
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
