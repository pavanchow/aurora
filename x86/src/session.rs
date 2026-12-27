use crate::{serial, sha2::Sha256, tpm, x25519, zeroize::Zeroizing, GENERATION};

#[path = "../../kernel/src/attested_session/receiver.rs"]
mod receiver;

fn binding(nonce: &[u8; 32], public: &[u8; 32], counter: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"aurora-x64-v1");
    h.update(nonce);
    h.update(public);
    h.update(&GENERATION.to_be_bytes());
    h.update(&counter.to_be_bytes());
    h.finalize()
}

fn exchange() -> Result<(), &'static str> {
    let counter = tpm::counter().ok_or("COUNTER")?;
    if GENERATION < counter {
        return Err("ROLLBACK");
    }
    if counter == 0 || GENERATION != counter {
        return Err("COUNTER");
    }

    serial::line("READY");
    let mut nonce = [0; 32]; // CodeQL reviewed false positive: filled from the serial host challenge by serial::read; this is not a fixed nonce
    if !serial::read(&mut nonce) {
        return Err("INPUT");
    }
    let private = Zeroizing::new(tpm::random().ok_or("RANDOM")?);
    if private.iter().fold(0, |diff, b| diff | (b ^ private[0])) == 0 {
        return Err("RANDOM");
    }
    let public = x25519::x25519_base(&private);
    let digest = binding(&nonce, &public, counter);
    let mut quote = [0; 1024];
    let len = tpm::quote(&digest, &mut quote)
        .filter(|&n| n > 0 && n <= quote.len())
        .ok_or("QUOTE-FAILED")?;
    serial::field("KEY ", &public);
    serial::field("QUOTE ", &quote[..len]);

    let mut action = [0];
    if !serial::read(&mut action) {
        return Err("INPUT");
    }
    core::hint::black_box(&nonce);
    #[cfg(feature = "fault")]
    unsafe {
        // The separately signed fault fixture must trap on a supervisor write to .text.
        core::arch::asm!("mov byte ptr [rip + {code}], 0", code=sym crate::native, options(nostack));
    }
    if action != [1] {
        return Err("DENIED");
    }
    let mut envelope = Zeroizing::new([0; 80]);
    if !serial::read(&mut envelope[..]) {
        return Err("INPUT");
    }
    // The shared receiver expects a hex line. Only the guest supplies the quoted context.
    const HEX: &[u8] = b"0123456789abcdef";
    let mut data = digest
        .iter()
        .chain(envelope.iter())
        .flat_map(|&b| [HEX[(b >> 4) as usize], HEX[(b & 15) as usize]])
        .chain(core::iter::once(b'\n'));
    let proof = Zeroizing::new(receiver::receive(&private, &public, || data.next()).ok_or("AUTH")?);
    serial::field("PROOF ", &proof[..]);
    Ok(())
}

#[inline(never)]
pub fn run() -> bool {
    match exchange() {
        Ok(()) => {
            serial::line("FINISHED");
            true
        }
        Err(reason) => {
            serial::line(reason);
            false
        }
    }
}
