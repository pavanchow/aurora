use crate::{
    console, entropy, mem, net, one_shot::command, println, room, session, wipe, zeroize::Zeroizing,
};

#[inline(never)]
fn serve() -> Option<()> {
    let mut setup = Zeroizing::new([0; room::SETUP]);
    if !console::receive_setup(&mut setup) {
        return None;
    }
    let mut caps = room::Room::seal(&setup)?;
    session::start();
    if !entropy::last_key_was_hardware()
        || !net::health::provision(caps.port, &setup[8..40], caps.allows_health())
    {
        return None;
    }
    let frame = mem::alloc_frame()?;
    for (i, &byte) in setup[40..64].iter().enumerate() {
        unsafe { core::ptr::write_volatile((frame + i) as *mut u8, byte) };
    }
    drop(setup);
    println!("[health] SEALED");
    for _ in 0..=24 {
        match command() {
            b'C' => {
                caps.cancel();
                println!("[health] CANCELLED");
                break;
            }
            b'P' => (),
            _ => return None,
        }
        let n = command() as usize;
        if n == 0 || n > room::MAX {
            return None;
        }
        let mut request = Zeroizing::new([0; room::MAX]);
        for byte in &mut request[..n] {
            *byte = command();
            if *byte == 0 {
                return None;
            }
        }
        let line = core::str::from_utf8(&request[..n]).unwrap_or_default();
        let response = caps.call(line, net::health::query);
        println!("[health] {}", response.as_deref().unwrap_or("DENIED"));
        if caps.closed() {
            break;
        }
    }
    if !caps.closed() {
        return None;
    }
    let usage = caps.usage();
    println!(
        "[health] USAGE {} {} {} {}",
        usage.calls, usage.denials, usage.executed, usage.reserved
    );
    (command() == b'W').then_some(())
}

pub fn run() -> ! {
    wipe::handoff(if serve().is_some() {
        wipe::Next::Scrubbed
    } else {
        wipe::Next::Abort
    })
}
