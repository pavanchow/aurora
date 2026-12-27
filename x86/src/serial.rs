use core::arch::asm;

const PORT: u16 = 0x3f8;

fn put(reg: u16, b: u8) {
    unsafe { asm!("out dx, al", in("dx") PORT+reg, in("al") b, options(nostack,nomem)) }
}

fn get(reg: u16) -> u8 {
    let b;
    unsafe { asm!("in al, dx", in("dx") PORT+reg, out("al") b, options(nostack,nomem)) }
    b
}

pub fn init() {
    put(1, 0);
    put(3, 0x80);
    put(0, 1);
    put(1, 0);
    put(3, 3);
    put(2, 7);
    put(4, 3);
}

fn send(b: u8) {
    for _ in 0..100_000 {
        if get(5) & 32 != 0 {
            put(0, b);
            return;
        }
        core::hint::spin_loop();
    }
}

pub fn line(msg: &str) {
    msg.bytes().for_each(send);
    send(b'\n');
}

pub fn field(label: &str, data: &[u8]) {
    const HEX: &[u8] = b"0123456789abcdef";
    label.bytes().for_each(send);
    for &b in data {
        send(HEX[(b >> 4) as usize]);
        send(HEX[(b & 15) as usize]);
    }
    send(b'\n');
}

pub fn read(dst: &mut [u8]) -> bool {
    let mut budget = 60_000_000;
    for b in dst {
        while get(5) & 1 == 0 {
            if budget == 0 {
                return false;
            }
            budget -= 1;
            core::hint::spin_loop();
        }
        *b = get(0);
    }
    true
}

pub fn exit(value: u32) -> ! {
    unsafe {
        asm!("out dx, eax", "cli", "2:", "hlt", "jmp 2b",
             in("dx") 0xf4u16, in("eax") value, options(noreturn))
    }
}
