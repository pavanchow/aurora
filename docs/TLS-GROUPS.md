# TLS 1.3 key exchange

The [wire codec](../kernel/src/tls.rs) sends exactly three shares. The
[exchange owner](../kernel/src/kex.rs) generates fresh keys before opening
a TCP connection. Both lists use this order.

| Group | IANA | Client bytes | Server bytes | Input to HKDF-Extract |
| --- | --- | ---: | ---: | --- |
| X25519MLKEM768 | 0x11ec | 1216 | 1120 | 32 ML-KEM then 32 X25519 |
| X25519 | 0x001d | 32 | 32 | 32 X25519 |
| secp384r1 | 0x0018 | 97 | 97 | 48-byte big-endian affine x |

For the hybrid group, the ML-KEM encapsulation key or ciphertext precedes
the X25519 public share in each direction. Both X25519 paths reject an
all-zero shared result. The hybrid path does this even when decapsulation
would return an implicit rejection secret. A mismatch in the ML-KEM
ciphertext does not select another group. The resulting traffic keys must
authenticate the server flight. See [RFC 10024 §4](https://www.rfc-editor.org/rfc/rfc10024.html#section-4),
[the IANA registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8)
and [ML-KEM-768](MLKEM.md).

The [2026 withdrawal](CRYPTO-REVIEW-v0.4.4.md) applies to the old P-384
scalar code. [The new fixed-operation ECDHE path](P384-ECDHE.md) is
separate from certificate verification. All three groups are legitimate
server choices. A successful TLS exchange alone says nothing about
whether hybrid key establishment was selected. Check the negotiated
group. Signing and certificate verification remain classical.

## Limits and key lifetime

- The four supported SHA-256 suites use ChaCha20-Poly1305, AES-128-GCM,
  AES-128-CCM or AES-128-CCM-8. The parser rejects other groups and
  suites, duplicate extensions, unsolicited server extensions, wrong
  session IDs, malformed lengths and HelloRetryRequest. There is no
  TLS 1.2 retry, PSK, early data or SHA-384 key schedule.
- Literal IPv4 identities omit SNI and continue to use IP SAN checks.
  Only the one-byte unprotected compatibility record is accepted before
  peer Finished. Protected or misplaced compatibility records abort.
  Record bounds include the content type and padding.
- Wrong hybrid lengths and invalid ECDHE shares send `illegal_parameter`.
  A failed local decapsulation-key check sends `internal_error`.
  Valid-length ciphertext rejection remains implicit. Protocol errors
  after ServerHello use protected alerts.
- Post-handshake KeyUpdate advances the receiving secret and record keys.
  A requested reply uses the old sending keys before advancing them.
  Bounded framing rejects unknown messages, invalid values, interleaved
  fragments and key changes away from a record boundary. NewSessionTicket
  is checked for framing then discarded. There is no ticket cache.
  Directional application secrets remain in the wiped connection state
  only until cleanup. See [RFC 8446 sections 4.6.3 and 7.2](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.6.3).
- A maximum-length 255-byte SNI produces 1768 handshake bytes in a
  2048-byte buffer. TCP segments the record. ServerHello must fit a
  single plaintext record and retain the exact share length. Later
  encrypted handshake messages share the existing 16 KiB assembly
  buffer. The record, byte and deadline limits still apply.
- The client draws two public random values and six independent 32-byte
  blocks for the two X25519 keys, P-384 scalar and ML-KEM seeds. It uses
  only 16 bytes from the second P-384 block. Each hardware draw must
  succeed. A repeated X25519 public key, invalid scalar or exhausted
  public matrix sampler aborts before transmission.
- Exchange scratch is fixed-size, stack-owned and allocation-free.
  The first agreement attempt retires all offers. Volatile guards clear
  the ephemeral secrets on ordinary error and success paths. The
  [connection owner](../kernel/src/net.rs) also clears traffic keys,
  intermediate secrets, transcript, buffered records and handshake
  buffers at return. The HTTP response belongs to the caller in the
  wiped network region. The authenticated request header uses guarded
  scratch. [Lifecycle limits](SECRET-LIFECYCLE-REVIEW-v0.4.4.md) include
  optimizer-created copies, registers and cache state. Panics use the
  forced wipe and do not run Rust destructors.

## Reproduction

Run from the repository root with QEMU and OpenSSL supporting
X25519MLKEM768. The test root is confined to the test build.

```sh
cargo test -p aurora-logic --lib kex::
cargo test -p aurora-logic --lib tls::
python3 scripts/check-tls-groups.py
python3 scripts/check-tls-keyupdate.py
```

The key schedule vector combines the OpenSSL exchange described in
[the primitive check](MLKEM.md) with [RFC 7748 §6.1](https://www.rfc-editor.org/rfc/rfc7748#section-6.1).
The two expected extract and client handshake traffic values were
generated separately with Python HMAC-SHA256 and the SHA-256 of the ASCII
string `aurora hybrid schedule`. The [peer check](../scripts/check-tls-groups.py)
requires both Finished messages, a verified leaf signature and an exact
HTTP 200 body from each single-group server. It repeats each with a
wrong-name certificate and tries a P-256-only peer. Each accepted connection
has one ClientHello. Five additional local peer cases verify fatal alerts
for a short hybrid share, an all-zero ECDHE share, an invalid compatibility
byte and compatibility records after ServerHello and after Finished.
These peers also check that no response is released and no second
connection is queued after the guest exits. The [boot gate](../scripts/boot-test.sh) also forces
X25519 and P-384. The [CCM8 peer](CCM8-INTEROP.md) remains separate.

The [update peer](../scripts/check-tls-keyupdate.py) compiles a small
[OpenSSL fixture](../scripts/fixtures/tls-keyupdate.c) using a C compiler
and pkg-config. It checks no update, one unrequested update, one requested
reply and two requested replies with the HTTP headers and body split
between key changes. OpenSSL verifies the returned update messages.
The host key-update vector was generated separately with Python HMAC-SHA256
from bytes 0 through 31 and the literal TLS HKDF labels.
