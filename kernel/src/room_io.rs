use crate::{
    console, entropy, mem, net, one_shot::command, println, room, session, syscall, wipe,
    zeroize::Zeroizing,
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
        if command() != b'P' {
            return None;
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
        let response = core::str::from_utf8(&request[..n])
            .ok()
            .and_then(|line| caps.call(line, net::health::query));
        println!("[health] {}", response.as_deref().unwrap_or("DENIED"));
        if caps.closed() {
            return (command() == b'W').then_some(());
        }
    }
    None
}

pub fn run() -> ! {
    let finished = serve().is_some();
    wipe::wipe();
    if finished {
        println!("[health] SCRUBBED");
        if command() == b'X' {
            println!("[health] TERMINATED");
            syscall::shutdown();
        }
    }
    println!("[health] ABORT");
    syscall::shutdown()
}
