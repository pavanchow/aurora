# Terminal stack and register checks

Run `python3 scripts/check-wipe-boundary.py` with the bare-metal Rust
target, QEMU TCG and LLVM or AArch64 binutils. This uses the
`smp-stop-test` kernel. The instrumentation adds one register pair,
a 16-byte stack write and named breakpoints. A private debugger socket
controls execution. QMP reads registers and physical RAM independently of
the UART text.

On one and four CPUs the test starts a session, then asks for a wipe,
replacement, shutdown, panic or EL1 data abort. For each of the ten runs
it checks X22, Q31 and the live stack control before retirement. It
removes the first breakpoint and stops at the first instruction of the
continuation or the fatal wait loop. It checks the exact PC, peer mask,
stack pointer, DAIF, NZCV, X0 through X30, Q0 through Q31, FPSR and
FPCR. It reads every byte of the main, task, secondary, exception,
shell-wipe and panic stacks. Missing controls or nonzero stack bytes fail
the test. The [peer gate](../scripts/check-smp-stop.py) separately
samples parked secondaries and forces panic while the UART lock is held.

The [terminal path](../kernel/src/wipe.rs) runs without calls after
discarding the last live frames, zeros its scratch stack and cleans and
invalidates each 64-byte line. A normal continuation keeps the interrupt
mask in X0 and a fixed action in X1. A forced halt keeps neither. The
UART fault report has a finite poll budget and bypasses the UART lock.
Its final line precedes retirement and cannot prove completion.

A privileged wipe or active-session replacement via SVC abandons the
caller. Returning internal boot and board diagnostics must keep their
live caller frames. The check samples one architectural boundary in
emulation. It cannot establish erasure of hidden CPU state, a physical
cache, other devices or unlisted RAM. The [full RAM canary](../scripts/physical-memory-test.py)
and [pre-reset bench](PI-PRE-RESET.md) have different coverage.
