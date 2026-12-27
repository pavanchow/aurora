#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]

extern crate alloc;
mod efi;
mod tcg;
mod work;
include!("shared.rs");

use core::sync::atomic::{AtomicPtr, Ordering};
use efi::{Firmware, Handle, Status};

static IMAGE: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());
static SERVICES: AtomicPtr<efi::System> = AtomicPtr::new(core::ptr::null_mut());

fn comparison(fw: &Firmware) -> Result<(), &'static str> {
    let pcrs = fw.pcrs()?;
    let composite = sha2::sha256(pcrs.as_flattened());
    fw.line("TPM 2.0   SHA-256 PCRs 0, 2, 4, 7   read only")?;
    fw.field("Composite ", &composite)?;
    let marker = sha2::sha256(&composite);
    if !work::base().is_multiple_of(4096) || work::SIZE != 256 * 1024 {
        return Err("ARENA");
    }
    let steps = work::run(&marker)?;
    if steps != 4 {
        return Err("METER");
    }
    fw.line("Kindling  41 < 42 is true   4 steps")?;
    fw.line("Workspace live")?;
    fw.pause(2)?;
    if cfg!(feature = "panic-fixture") {
        panic!();
    }
    Ok(())
}

fn application(fw: &Firmware) -> Status {
    if !fw.secure() {
        let _ = fw.line("Aurora refused: Secure Boot required");
        let _ = fw.pause(5);
        return efi::SECURITY;
    }
    if fw
        .line("Aurora   x86-64 firmware session   Secure Boot enabled")
        .is_err()
    {
        return efi::DEVICE;
    }
    let result = comparison(fw);
    if !work::scrub() {
        let _ = fw.line("Workspace verification failed");
        let _ = fw.pause(5);
        return efi::DEVICE;
    }
    let status = match result {
        Ok(()) => 0,
        Err(reason) => {
            let _ = fw.line("Session refused");
            let _ = fw.line(reason);
            efi::DEVICE
        }
    };
    if fw.line("Workspace cleared   256 KiB").is_err()
        || fw.line("Returning to firmware").is_err()
        || fw.pause(5).is_err()
    {
        return efi::DEVICE;
    }
    status
}

#[no_mangle]
unsafe extern "efiapi" fn efi_main(image: Handle, table: *mut efi::System) -> Status {
    let Some(fw) = Firmware::from_system(table) else {
        return efi::INVALID;
    };
    if image.is_null() {
        return efi::INVALID;
    }
    IMAGE.store(image, Ordering::Release);
    SERVICES.store(table, Ordering::Release);
    let status = application(&fw);
    SERVICES.store(core::ptr::null_mut(), Ordering::Release);
    status
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    let table = SERVICES.swap(core::ptr::null_mut(), Ordering::AcqRel);
    if let Some(fw) = unsafe { Firmware::from_system(table) } {
        let cleared = work::scrub();
        let _ = fw.line(if cleared {
            "Panic   workspace cleared"
        } else {
            "Panic   scrub failed"
        });
        let _ = fw.pause(5);
        unsafe {
            (fw.exit)(
                IMAGE.load(Ordering::Acquire),
                efi::ABORTED,
                0,
                core::ptr::null(),
            );
        }
    }
    loop {
        core::hint::spin_loop();
    }
}
