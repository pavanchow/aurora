# Two concurrent TCP streams

Run `python3 scripts/check-tcp-streams.py` from the repository root with
the bare-metal Rust target and QEMU installed. The test uses a private
socket pair. It needs neither external networking nor elevated privileges.

The shell command `fetch --pair <http-url> <http-url>` performs two bounded
HTTP GETs. The [connector](../kernel/src/net/pair.rs) checks the session's
network grant for **both** hosts and ports before doing any DNS or ARP.
It accepts no credentials, redirects or HTTPS URLs. Resolution is sequential.
The two TCP handshakes and transfers then share one CPU and polled NIC.
Each stream has its own source port, sequence state, deadline, byte budget
and 32 KiB response buffer. The shell waits for both outcomes and reports
them in argument order. A failed stream can finish alongside a successful
one. Both response buffers and all eight TX buffers live in the existing
wiped network region.

The [sender](../kernel/src/net/transport.rs) starts with 1,400 bytes of
congestion credit, capped at 5,600 bytes and limited by the advertised
peer window. ACKs drive slow start and additive growth. On timeout the
sender reduces its threshold to half the outstanding bytes with a 2,800
byte floor, resets credit to 1,400 and retries the oldest unacknowledged
prefix at most twice. A zero window permits a one-byte probe every two
seconds. The 15-second deadline and 4 MiB received-frame cap apply per
stream after resolution. Unmatched traffic has a separate 4 MiB cap shared
by the pair. Reordered bytes are discarded and cumulatively acknowledged
at the gap. There is no selective ACK, out-of-order cache, general socket
API or concurrent TLS session support.

The [packet peer](../scripts/check-tcp-streams.py) waits for both SYNs
before replying. It holds one window shut while the other stream handles
a reordered FIN and duplicate prefix. It then accepts one persist probe,
drops the next segment and checks the exact retransmission. A second pair
checks that a reset affects only its own stream. The gate also checks
denial before grants, with a mismatched port and after revocation, then
requires a response marker in network memory before wipe and zero matches
across the kernel's managed scan afterward. This is a guest scan.
[Host tests](../logic/tests/net_proto.rs) exercise larger multi-segment
flights, loss recovery, sequence wrap and congestion limits separately.
