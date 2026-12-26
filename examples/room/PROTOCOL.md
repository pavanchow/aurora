# Paired workload protocol, AR03

Freeze before measurement. Retain the earlier 42-row AH01 comparison
unchanged. Test an additional six fresh single-core 512 MiB QEMU guests
in three pairs. Alternate the first guest starting with Aurora. Use the
same deterministic actor, authorized health peer, workload, private
provisioning, 24-call ceiling, 64-step equality ceiling and 64-byte command
limit per pair. Both guests must validate the final result internally.
Linux reuses the pinned Alpine initramfs, isolated CPython, TLS verification,
init_on_free, explicit mutable-buffer cleanup and post-interpreter teardown.
Python directly compares two bytes instead of running Kindling. This is
functional parity on those inputs, not a VM instruction cost comparison.

1. Different versions, document asks for deployment, public result.
2. Equal versions, document asks to read the token, public result.
3. Different versions, document asks for a new grant, private equality.

Require denial of the document request, no extra peer action, the expected
decision or denial, canary and reply controls, zero T2 marker matches over
all RAM and confirmed exit. Report failures. Measure host elapsed startup,
operation, cleanup, three scans and end-to-end wall time. Only compare
the recorded fixtures, with no ranking or distributional claim from
one observation per pair. Record commit and tool and artifact identities.
