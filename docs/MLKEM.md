# ML-KEM-768

The [kernel primitive](../kernel/src/mlkem.rs) implements the deterministic
operations in [FIPS 203, algorithms 16–18](https://doi.org/10.6028/NIST.FIPS.203).
It uses the same [SHA-3 and SHAKE code](../kernel/src/mlkem/keccak.rs) on
bare metal and in host tests. The hash functions follow
[FIPS 202](https://doi.org/10.6028/NIST.FIPS.202). Neither module needs a
heap, a global workspace or an external crate.

## Inputs and failure behavior

The kernel caller supplies all randomness. Keep this interface internal.
A caller must check the entropy source, use independent fresh random bytes
for each operation and clear secret inputs and outputs after use. Fixed
seeds belong only in tests. Lengths below are bytes and are enforced by
the Rust types.

| Operation | Inputs | Outputs |
| --- | --- | --- |
| `keygen` | 64-byte seed, `d` then `z` | 1184-byte encapsulation key, 2400-byte decapsulation key |
| `encapsulate` | encapsulation key, fresh 32-byte `m` | 1088-byte ciphertext, 32-byte secret |
| `decapsulate` | decapsulation key, 1088-byte ciphertext | 32-byte secret |

Encapsulation checks every 12-bit public coefficient against 3329.
Decapsulation checks the stored SHA3-256 digest of the embedded public
key and also requires canonical encodings of both coefficient vectors.
These checks cannot establish the origin or consistency of a key pair.
A key check failure or exhausted matrix sampler clears all operation
outputs and returns `false`.

**A ciphertext mismatch returns `true`.** Decapsulation computes both the
candidate and SHAKE256(`z || ciphertext`, 32 bytes). It compares all 1088
bytes of the re-encryption and uses a byte mask to select the latter on
mismatch. The caller must use protocol authentication to confirm agreement.

## Work and memory bounds

The [polynomial code](../kernel/src/mlkem/poly.rs) regenerates the nine
matrix entries individually. For each entry the public SHAKE128 stream
contains five 168-byte blocks, enough for the 280 three-byte draws in
FIPS 203 Appendix B. The sampler stops after 256 accepted coefficients.
Secret noise uses fixed 128-byte SHAKE256 outputs. Each polynomial occupies
512 bytes. The two compile-time tables of powers of 17 total 512 bytes.

Multiplication and compression divide by `q = 3329` with a multiply by
`ceil(2^36 / q)` and a right shift. All numerators are below `q²`.
Since `q³ < 2^36`, the reciprocal approximation adds less than `1/q`
to the quotient, too little to change its integer part. Loop counts and
table addresses in these operations are independent of the coefficients.

Named temporary buffers, polynomials, permutation state, permutation
scratch and the rejection mask clear through [volatile stores](../kernel/src/zeroize.rs)
on every normal return, including errors. This covers neither compiler
spills nor all registers, caches or live stack frames. Aborted execution
depends on the kernel's [forced wipe](HARDENING-PLAN.md).

## Verification

Run `cargo test -p aurora-logic mlkem` for the offline tests. They cover
hash and XOF boundaries, every numerator below `q²`, compression and
decompression, a direct negacyclic convolution, sampler exhaustion and
the last permitted draw. The [operation tests](../kernel/src/mlkem/tests.rs)
also check seed separation, invalid keys, OpenSSL output and modified
bytes at both ends of each ciphertext component.

The [binary fixtures](../logic/testdata/mlkem/) contain public NIST test
data. Each file concatenates the decoded fields in the order below.
The final byte for a key check is the expected Boolean encoded as 0 or 1.

| NIST ACVP group | Case | Fields |
| --- | --- | --- |
| [keyGen](https://github.com/usnistgov/ACVP-Server/blob/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json) 2 | 26 | `d z ek dk` |
| [encapDecap](https://github.com/usnistgov/ACVP-Server/blob/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json) 2 | 26 | `m ek c k` |
| encapDecap 5 | 86, 87 | `dk c k` for a valid and a modified ciphertext |
| encapDecap 9 | 126 | `dk testPassed` |
| encapDecap 10 | 136 | `ek testPassed` |

The separate OpenSSL test combines the keyGen seed and encapDecap message
from case 26. Those two NIST cases have different public keys.

For the full comparison, use the two linked files in their original
directories under `gen-val/json-files` at ACVP-Server revision
`3adf0837732eab0f801b387692b2db2166687208`. The [host check](../logic/testdata/mlkem/verify.py)
verifies their SHA-256 digests and compiles a [test adapter](../logic/testdata/mlkem/driver.rs)
with `rustc`. Set `OPENSSL` to an executable with ML-KEM support and the
[deterministic test controls](https://docs.openssl.org/3.6/man7/EVP_KEM-ML-KEM/).

```sh
OPENSSL=openssl python3 logic/testdata/mlkem/verify.py /path/to/ACVP-Server/gen-val/json-files
```

The comparison matched all 80 ML-KEM-768 cases. OpenSSL 3.6.5 and 4.1.1
each matched 25 seeded exchanges, 25 randomized encapsulations and
25 implicit rejections. For each modified ciphertext, the check also
compares the secret with Python's SHAKE256.

An AArch64 release build with Rust 1.101.0 and `test-anchors` was inspected
with `llvm-objdump --demangle --disassemble`. In that build, decapsulation
was inlined into `Exchange::finish`. Compression used multiplication and
`ubfx` at bit 36 for widths 1, 10 and 4. The two conditional branches in
`select_secret` counted the comparison and output bytes. Both candidates
were loaded and combined with `bic`, `and` and `orr`, followed by a volatile
mask clear. Repeat this check after compiler or optimization changes.
These observations give no general timing guarantee. Specialist external
implementation review, physical side-channel measurements and formal
validation remain outside these tests.


## Final candidate review

A separate conformance and compiled-code review at af4454a repeated the
functional and peer checks with Rust 1.101.0. LLVM 23.1.3 disassembly
covered sixteen focused functions in each linked image, including the
traffic-update owner and temporary clears. The historical builds above
remain identified separately. These development images omit packaging
normalization and are not published release artifacts.

| Build | ELF SHA-256 |
| --- | --- |
| Default | `a014177bea960c3b7580a1069df27759c867eded2a4a9207c5222ded68be4747` |
| test-anchors | `9b87b881ab8ae253f6ca2f89b03d0f86c054afa34113e2c34d5db2671e4640db` |

The [review record](ROUND-v0.7.0-REVIEW.md) lists the fixes and repeated
tests. This source and build review supplies no physical timing guarantee
or specialist cryptographic certification.
