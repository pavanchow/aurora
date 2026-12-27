# P-384 ECDHE

[The exchange primitive](../kernel/src/ecdh_p384.rs) has its own field and
point operations. The [P-384 certificate verifier](../kernel/src/ecdsa_p384.rs)
uses variable-time arithmetic on public inputs. Its historical ECDH helpers
must stay off the TLS secret path.

## Interface and validation

The caller provides a fresh 48-byte big-endian scalar from hardware entropy.
The valid interval is `1 <= k < n` for the [P-384 parameters in RFC 5903,
section 3.2](https://www.rfc-editor.org/rfc/rfc5903#section-3.2). A zero
or out-of-range candidate fails without reduction modulo the group order.

- `public_key` returns the 97-byte uncompressed SEC1 encoding of `kG`, or
  `None` on failure.
- `shared_secret` accepts exactly `04 || X || Y` with 48 bytes per
  coordinate. It rejects infinity, out-of-range coordinates and points
  outside `y² = x³ − 3x + b` before multiplication. The curve has cofactor
  one. These checks implement [RFC 8446, section 4.2.8.2](https://www.rfc-editor.org/rfc/rfc8446#section-4.2.8.2).
- Success writes the 48-byte big-endian affine x-coordinate including
  leading zeros, as required by [RFC 8446, section 7.4.2](https://www.rfc-editor.org/rfc/rfc8446#section-7.4.2).
  Failure returns `false` and clears all 48 bytes. The caller must check the
  Boolean because a finite P-384 point can have x equal to zero.

## Scalar-independent arithmetic

The field uses six little-endian 64-bit limbs in Montgomery form with
`R = 2^384`. Let `r = 2^64`. Each of six multiply rounds adds a word
product and a multiple of `p` to the accumulator, then shifts out one zero
word. The cancellation factor is `2^32 + 1` since its product with the low
word of `p` is `r − 1`. Each inner product plus accumulator word and carry
fits in 128 bits. Starting with `t < 2p`, the two additions give
`t + aᵢ·b + m·p < 2p + 2(r − 1)p = 2rp`. After the shift the same bound
`t < 2p` holds. One masked subtraction including the high carry suffices.
Subtraction adds back the modulus under a borrow mask.

Points use homogeneous coordinates `(X/Z, Y/Z)` with identity `(0:1:0)`.
[Renes, Costello and Batina's complete formula for a = −3](https://www.hyperelliptic.org/EFD/g1p/auto-shortw-projective-3.html#addition-add-2015-rcb-3)
handles doubling, opposite points and either input at infinity. Starting
at the identity, each of 384 steps computes both `2A` and `2A + Q` and
selects all 18 words with a bit mask. The accumulator therefore represents
the prefix read so far times `Q`. No scalar bit selects a table address.

Inversion uses 384 square-and-multiply steps with the public exponent
`p − 2`. Scalar validity and nonzero final Z mask the encoded output after
the fixed arithmetic. Peer validation, the request for a public y-coordinate
and the returned success status are observable.

## Cleanup and verification

The primitive uses fixed stack storage and no global state. Field words,
point coordinates and the eight-word multiply accumulator use
[volatile clearing](../kernel/src/zeroize.rs) on drop. Arithmetic copies its
result out before dropping local scratch so a move cannot skip that wipe.
The caller owns the original scalar and the successful shared secret and
must guard both on every return path. Compiler spills, registers, caches and
interrupted frames remain outside this local guarantee. See the
[secret lifecycle limits](SECRET-LIFECYCLE-REVIEW-v0.4.4.md).

Run the [eight host tests](../kernel/src/ecdh_p384/tests.rs) in both profiles.

```sh
cargo test -p aurora-logic --lib ecdh_p384
cargo test --release -p aurora-logic --lib ecdh_p384
```

The tests check both public keys and both directions of the
[RFC 5903 exchange](https://www.rfc-editor.org/rfc/rfc5903#section-8.2).
The OpenSSL fixtures use scalars `2^383 + 0x406` and `2` for a leading-zero
secret, and scalar `1` with the even-y point at x zero for the canonical
encoding check. Other cases cover the scalar boundaries, exceptional point
sums, field carries and borrows, malformed encodings and clearing on failure.

An additional optimized host comparison with OpenSSL 4.0.0 matched 512
public points and 512 shared secrets. The local scalars were the 384 powers
of two below `2^384`, `n − 1` through `n − 32`, then 96 deterministic
fixtures. Fixture `i` is the big-endian SHA-384 digest of the ASCII string
`Aurora P-384 public fixture i` with a decimal counter starting at 0,
reduced modulo `n − 1` and incremented by one. Peer counters ran from 96
through 607. OpenSSL computed each secret from the peer side. These public
test scalars are for reproducibility only.

## Machine code

Inspect the linked image after changes to the code, compiler or build flags.

```sh
(cd kernel && cargo build --release --target aarch64-unknown-none-softfloat)
elf=kernel/target/aarch64-unknown-none-softfloat/release/aurora-kernel
llvm-nm -S --demangle "$elf" | grep ecdh_p384
llvm-objdump -dC --no-show-raw-insn "$elf" | less
```

The softfloat review covered two integrated development ELFs built with
link-time optimization and `test-anchors`. Their SHA-256 digests identify
the inspected builds only. Release artifacts must omit this feature.

| Rust | SHA-256 |
| --- | --- |
| 1.101.0 | `e2d950bcfc4b7970f08623b833fa9b86241493b2c0e73cfcc99ec35b6c396c9c` |
| 1.100.1 | `8509afa6e51498a5775de2c4ab612b1096754b8dd94a56b345bbffa09db4e528` |

In both linked images the scalar loop used `neg`, `and` and `orr` to select point words.
Its bounds were 48 bytes and eight bits. The inversion loop used six
words and 64 bits. Its six `csel` instructions chose addresses according
to the public exponent. The output path branches on whether y was
requested. The public key wrapper branches on the returned validity flag
after computing the point. The multiplier cleared its 48-byte result
scratch and 64-byte accumulator through volatile byte stores. The scalar
range check, complete addition, field add, subtraction and final reduction
had no conditional jumps. The multiplier's sole conditional jump counted
six limbs. The shared-secret wrapper was inlined into its caller.

This inspection covers the reviewed code generation. Rust gives no
constant-time guarantee across compiler versions. Instruction timing on
silicon, physical side channels, fault resistance and specialist external review
require separate evidence from the functional and interoperability checks.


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
