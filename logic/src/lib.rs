//! Host-testable core of the Aurora kernel.
//!
//! These modules are the *same source files* the bare-metal kernel compiles, but
//! pulled in here and built for the host so their algorithms can be unit-tested
//! with `cargo test`. They are deliberately free of any hardware access, `asm!`,
//! or MMIO so the exact code that runs on the aarch64 kernel is what the tests
//! exercise. The single source of truth lives under `kernel/src/`.

#[cfg(test)]
#[path = "../../kernel/src/health.rs"]
mod health;

#[cfg(test)]
#[path = "../../kernel/src/attested_session/receiver.rs"]
mod attested_receiver;

#[cfg(test)]
#[path = "../../kernel/src/room.rs"]
mod room;

#[cfg(test)]
#[path = "../../kernel/src/smp/admission.rs"]
mod admission;

#[cfg(test)]
#[path = "../../kernel/src/smp/work.rs"]
mod smp_work;

#[cfg(test)]
#[path = "../../kernel/src/virtio_reset.rs"]
mod virtio_reset;

#[path = "../../kernel/src/bigint.rs"]
pub mod bigint;

#[path = "../../kernel/src/crypto.rs"]
pub mod crypto;

#[path = "../../kernel/src/aes_gcm.rs"]
pub mod aes_gcm;

#[path = "../../kernel/src/sha2.rs"]
pub mod sha2;

#[path = "../../kernel/src/x25519.rs"]
pub mod x25519;

#[path = "../../kernel/src/ed25519.rs"]
pub mod ed25519;

#[path = "../../kernel/src/kex.rs"]
pub mod kex;

#[path = "../../kernel/src/mlkem.rs"]
pub mod mlkem;

#[path = "../../kernel/src/ecdsa_p256.rs"]
pub mod ecdsa_p256;

#[path = "../../kernel/src/ecdsa_p384.rs"]
pub mod ecdsa_p384;

#[path = "../../kernel/src/ecdh_p384.rs"]
pub mod ecdh_p384;

#[path = "../../kernel/src/rsa.rs"]
pub mod rsa;

#[path = "../../kernel/src/x509.rs"]
pub mod x509;

#[path = "../../kernel/src/trust_store.rs"]
pub mod trust_store;

// Included only for its host-testable generic state machine; the MMIO wrapper is
// cfg-gated out when `test` is enabled, so the host crate still has no hardware access.
#[cfg(test)]
#[path = "../../kernel/src/rng200.rs"]
mod rng200;

#[path = "../../kernel/src/public_roots.rs"]
mod public_roots;

#[path = "../../kernel/src/certchain.rs"]
pub mod certchain;

#[path = "../../kernel/src/ocsp.rs"]
pub mod ocsp;

#[path = "../../kernel/src/tls.rs"]
pub mod tls;

#[path = "../../kernel/src/frame_alloc.rs"]
pub mod frame_alloc;

#[path = "../../kernel/src/heap.rs"]
pub mod heap;

#[path = "../../kernel/src/vault.rs"]
pub mod vault;

#[path = "../../kernel/src/broker.rs"]
pub mod broker;

#[path = "../../kernel/src/netcap.rs"]
pub mod netcap;

#[path = "../../kernel/src/zeroize.rs"]
pub mod zeroize;

#[path = "../../kernel/src/native_task.rs"]
pub mod native_task;

#[path = "../../kernel/src/ptable.rs"]
pub mod ptable;

// The transport-and-resolver wire logic (UDP, DNS, TCP, HTTP), mounted from the
// exact kernel source so `cargo test` exercises the same encode/parse/checksum
// code the kernel runs. It is pure (no `asm!`, no MMIO), so it builds on the host.
#[path = "../../kernel/src/proto.rs"]
pub mod proto;

// The EL0 syscall pointer-range validator, mounted from the exact kernel source
// so `cargo test` exercises the same bounds check the kernel runs. It is pure (no
// `asm!`, no MMIO), so it builds and is unit-tested on the host.
#[path = "../../kernel/src/uaccess.rs"]
pub mod uaccess;

#[path = "../../kernel/src/runqueue.rs"]
pub mod runqueue;

// The bounded shell-history ring, mounted from the exact kernel source so
// `cargo test` exercises the same cap logic the kernel runs. It is pure (no
// `asm!`, no MMIO) and uses `alloc::` paths, so it builds on the host.
#[path = "../../kernel/src/history.rs"]
pub mod history;

// The embedded Kindling bytecode runtime, mounted from the exact kernel source
// so `cargo test` exercises the same interpreter the kernel runs. `alloc` is
// available on the host and the vendored modules use `alloc::` paths.
extern crate alloc;

#[path = "../../kernel/src/kindling/mod.rs"]
pub mod kindling;

/// A host-only tree-walking reference interpreter plus a random program
/// generator, used to differentially test the bytecode VM.
pub mod kref;

use kindling::Outcome;

/// Compile and run a Kindling program on the bytecode VM, returning the produced
/// value and anything it printed.
pub fn run_kindling(src: &str) -> Result<(Outcome, String), String> {
    // Unlimited: the differential test compares pure language semantics against
    // the reference interpreter, so the kernel's compute resource caps (depth,
    // heap bytes) must not perturb it. The caps are exercised by their own unit
    // tests in the VM module.
    let r = kindling::run_source_limited(
        src,
        u64::MAX,
        usize::MAX,
        usize::MAX,
        usize::MAX,
        usize::MAX,
    )?;
    Ok((r.value, r.output))
}

/// Evaluate a Kindling program with the independent tree-walking reference
/// interpreter, returning the produced value and anything it printed.
pub fn eval_reference(src: &str) -> Result<(Outcome, String), String> {
    let tokens = kindling::lexer::tokenize(src)?;
    let ast = kindling::parser::parse(tokens)?;
    let mut interp = kref::interp::Interp::new();
    let value = interp.run(&ast)?;
    Ok((kref::interp::to_outcome(&value), interp.take_output()))
}

#[cfg(test)]
#[path = "../../kernel/src/smp/routes.rs"]
mod routes;

#[cfg(test)]
#[path = "../../kernel/src/rtc/ds3231.rs"]
mod ds3231;

#[cfg(test)]
#[path = "../../kernel/src/net/genet.rs"]
mod genet;

#[cfg(test)]
#[path = "../../kernel/src/smp/task_state.rs"]
mod task_state;

#[cfg(test)]
#[path = "../../kernel/src/smp/service_state.rs"]
mod service_state;
