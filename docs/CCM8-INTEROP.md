# TLS 1.3 CCM8 interoperability

Run `python3 scripts/check-ccm8.py` from the repository root. The
[gate](../scripts/check-ccm8.py) needs the bare-metal Rust target, QEMU
with user networking, Python 3, Bash, OpenSSL for the test PKI and
Mbed TLS's `ssl_server2` test program. Set `MBEDTLS_SERVER` to its
executable path if it is outside PATH. Check that
`ssl_server2 help_ciphersuites` lists `TLS1-3-AES-128-CCM-8-SHA256`.
The program and its response format matter. The shared libraries alone
are insufficient. A missing or incompatible peer fails the test.

Each invocation builds a separate `test-anchors` guest, generates two
leaf certificates from the [public test PKI](../scripts/gen-testchain.sh)
and boots two fresh single-CPU, 512 MiB QEMU guests. Each guest gets a
network grant for one local endpoint. The peer binds loopback, forces
TLS 1.3, X25519 and CCM8 and disables tickets. Its listening message
gates startup. Neither guest uses insecure mode.

1. A trusted chain with a mismatched name must produce the specific
   guest name rejection. The server must report a failed handshake
   without an HTTP GET.
2. With the matching name the guest must verify the ECDSA P-256 leaf
   signature and report authenticated TLS 1.3 with suite 0x1305. The peer
   must report the same suite, receive exactly one GET for the fixture
   path and send its known HTML response. The guest must return status
   200, the correct length and the exact 96-byte body as rendered by
   the console, including escaped carriage returns.

The gate requires clean guest shutdown in both cases. On macOS, eight
consecutive runs with Mbed TLS 4.0.0, OpenSSL 3.6.5, Python 3.13.16,
Rust 1.101.0 and QEMU 11.1.2 produced the same outcomes. Each pair checks
this single peer and suite. It supplies no evidence for another exchange
group, general TLS conformance, or the security of short tags. The test
root stays out of release images.
