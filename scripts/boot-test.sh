#!/usr/bin/env bash
#
# Aurora boot test: the correctness gate for a real kernel.
#
# Builds the aarch64 kernel, boots it headless in QEMU with a hard timeout,
# pipes a short shell session over the UART, captures all console output, and
# asserts the markers that prove the kernel actually ran: boot banner, MMU on,
# allocators, timer IRQ firing, two tasks making interleaved progress, a syscall
# round-trip, the interactive shell, and a clean power-off. Exits non-zero if any
# marker is missing, the kernel panics or faults, or it times out.

set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KERNEL_DIR="$ROOT/kernel"
ELF="$KERNEL_DIR/target/aarch64-unknown-none-softfloat/release/aurora-kernel"
TIMEOUT_SECS="${AURORA_BOOT_TIMEOUT:-60}"

QEMU="${QEMU:-qemu-system-aarch64}"

red()   { printf '\033[31m%s\033[0m\n' "$*"; }
green() { printf '\033[32m%s\033[0m\n' "$*"; }
info()  { printf '\033[36m%s\033[0m\n' "$*"; }

command -v "$QEMU" >/dev/null 2>&1 || { red "error: $QEMU not found (install QEMU)"; exit 2; }

# Portable timeout wrapper: prefer timeout, then gtimeout, else a manual watchdog.
run_with_timeout() {
    local secs="$1"; shift
    if command -v timeout >/dev/null 2>&1; then
        timeout "$secs" "$@"
    elif command -v gtimeout >/dev/null 2>&1; then
        gtimeout "$secs" "$@"
    else
        "$@" &
        local pid=$!
        ( sleep "$secs"; kill -9 "$pid" 2>/dev/null ) &
        local watch=$!
        wait "$pid"; local rc=$?
        kill -9 "$watch" 2>/dev/null
        return $rc
    fi
}

info "[1/3] building kernel (release, aarch64-unknown-none-softfloat)"
( cd "$KERNEL_DIR" && cargo build --release --features test-anchors ) || { red "build failed"; exit 2; }
[ -f "$ELF" ] || { red "kernel ELF not found at $ELF"; exit 2; }

OUT="$(mktemp)"

# Deterministic end-to-end proof of the TCP + HTTP path: serve a file with a
# known unique payload from a local HTTP server on the host. QEMU user-net maps
# the host at 10.0.2.2, so from inside Aurora `fetch http://10.0.2.2:<port>/...`
# must return this exact payload. No dependency on flaky external internet.
PAYLOAD='COLLATZ-STOP-27=111 PEAK=9232 SENTINEL=Zx9Q'
WWW_DIR="$(mktemp -d)"
printf '%s\n' "$PAYLOAD" > "$WWW_DIR/collatz.txt"
printf 'SCOPED-NET-OK-Q8v3\n' > "$WWW_DIR/scoped.txt"
# The https server (openssl s_server -HTTP) serves a file verbatim, so bake a
# complete HTTP/1.0 response whose body is the same known payload + sentinel.
printf 'HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n%s\n' "$PAYLOAD" \
    > "$WWW_DIR/secure.txt"

# Near-max request target (255 bytes) used to exercise the worst-case POST buffer.
LONG_POST_PATH="/post/$(python3 -c 'print("a"*240)')"

# Emit COUNT copies of a single character (used to build deeply nested programs).
repeat_char() {
    python3 -c "import sys; sys.stdout.write(sys.argv[1]*int(sys.argv[2]))" "$1" "$2"
}

# Emit COUNT copies of a string (used to build deep assignment / if / while / call
# chains for the parser recursion-bound gates).
repeat_str() {
    python3 -c "import sys; sys.stdout.write(sys.argv[1]*int(sys.argv[2]))" "$1" "$2"
}

# Pick distinct free TCP ports on loopback. Hold every socket open until all
# 14 ports are printed; opening and closing one socket per call lets the kernel
# hand back the same ephemeral port twice (the HTTP and P-384 servers collided
# that way in CI).
PORTS="$(python3 - <<'PY'
import socket
sockets = []
try:
    for _ in range(16):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        sockets.append(s)
    print(" ".join(str(s.getsockname()[1]) for s in sockets))
finally:
    for s in sockets:
        s.close()
PY
)"
read -r HTTP_PORT HTTPS_PORT AUTH_PORT UNTRUST_PORT BROKEN_PORT WRONG_PORT \
    AES_PORT P384_PORT CHUNKED_PORT REDIRECT_PORT BROKER_PORT CCS_PORT DRIB_PORT DNS_PORT \
    OCSP_PORT CCM_PORT <<< "$PORTS"

REDIRECT_PID=""
info "[server] starting local HTTP server on 127.0.0.1:${HTTP_PORT} serving collatz.txt"
( cd "$WWW_DIR" && exec python3 -m http.server "$HTTP_PORT" --bind 127.0.0.1 ) \
    >"$WWW_DIR/server.log" 2>&1 &
HTTP_PID=$!
disown "$HTTP_PID" 2>/dev/null || true

# Local HTTP/1.1 chunked-transfer test server.
python3 "$ROOT/scripts/chunked-test-server.py" "$CHUNKED_PORT" >"$WWW_DIR/chunked.log" 2>&1 &
CHUNKED_PID=$!
disown "$CHUNKED_PID" 2>/dev/null || true
python3 "$ROOT/scripts/redirect-test-server.py" "$REDIRECT_PORT" >"$WWW_DIR/redirect.log" 2>&1 &
REDIRECT_PID=$!
disown "$REDIRECT_PID" 2>/dev/null || true

# A local TLS 1.3 server for the deterministic HTTPS gate: a from-scratch client
# needs a real TLS 1.3 peer. Use OpenSSL s_server with a self-signed Ed25519 leaf
# (so the ed25519 CertificateVerify path is exercised) and only the ChaCha20
# cipher suite Aurora offers. The SAN carries IP:10.0.2.2 so a by-IP fetch can
# reach the authenticated-to-leaf level without DNS.
HTTPS_OK=0
if command -v openssl >/dev/null 2>&1; then
    openssl req -x509 -newkey ed25519 -keyout "$WWW_DIR/srv.key" -out "$WWW_DIR/srv.crt" \
        -days 3650 -nodes -subj "/CN=aurora.local" \
        -addext "subjectAltName=DNS:aurora.local,IP:10.0.2.2" >/dev/null 2>&1 \
        && HTTPS_OK=1
fi
HTTPS_PID=""
if [ "$HTTPS_OK" -eq 1 ]; then
    info "[server] starting local TLS 1.3 server on 127.0.0.1:${HTTPS_PORT} (Ed25519, ChaCha20)"
    ( cd "$WWW_DIR" && exec openssl s_server -accept "$HTTPS_PORT" -naccept 60 \
        -cert srv.crt -key srv.key -tls1_3 \
        -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -HTTP ) \
        >"$WWW_DIR/tls-server.log" 2>&1 &
    HTTPS_PID=$!
    disown "$HTTPS_PID" 2>/dev/null || true
else
    red "[server] openssl unavailable; the local HTTPS gate cannot run"
fi

# The AUTHENTICATED gate: a deterministic ECDSA P-256 chain (root -> intermediate
# -> leaf, CN=aurora.local, SAN IP:10.0.2.2) whose root public key is embedded in
# the kernel trust store (kernel/src/trust_store.rs). Each s_server sends the leaf
# plus the intermediate (via -cert_chain); Aurora anchors the intermediate to the
# embedded root. Three sibling servers present the rejection cases: an untrusted
# root, a tampered (broken) chain signature, and a wrong-name leaf.
CHAIN_OK=0
OCSP_OK=0
CHAIN_DIR=""
AUTH_PID=""; UNTRUST_PID=""; BROKEN_PID=""; WRONG_PID=""; AES_PID=""; P384_PID=""; CCM_PID=""; BROKER_PID=""; OCSP_PID=""
if [ "$HTTPS_OK" -eq 1 ]; then
    CHAIN_DIR="$(mktemp -d)"
    if bash "$ROOT/scripts/gen-testchain.sh" "$CHAIN_DIR" >/dev/null 2>&1; then
        CHAIN_OK=1
        serial=$(openssl x509 -in "$CHAIN_DIR/leaf.crt" -noout -serial | cut -d= -f2)
        printf 'V\t491231235959Z\t\t%s\tunknown\t/CN=aurora.local\n' "$serial" > "$CHAIN_DIR/ocsp-index.txt"
        if openssl ocsp -index "$CHAIN_DIR/ocsp-index.txt"             -rsigner "$CHAIN_DIR/int.crt" -rkey "$CHAIN_DIR/int.key"             -CA "$CHAIN_DIR/int.crt" -issuer "$CHAIN_DIR/int.crt"             -sha256 -ndays 30 -no_nonce -resp_no_certs -cert "$CHAIN_DIR/leaf.crt"             -respout "$CHAIN_DIR/leaf-ocsp.der" >/dev/null 2>&1; then
            OCSP_OK=1
        else
            red "[server] could not generate the boot-test OCSP staple"
        fi
    else
        red "[server] test-chain generation failed; the authenticated TLS gate cannot run"
    fi
fi

# Start one TLS 1.3 s_server that serves secure.txt over an ECDSA leaf, sending
# the given chain. $1 port, $2 leaf cert, $3 leaf key, $4 chain file; optional
# $5 ciphersuite, $6 group.
start_chain_server() {
    local suite="${5:-TLS_CHACHA20_POLY1305_SHA256}"
    local group="${6:-}"
    local -a go=()
    [ -n "$group" ] && go=(-groups "$group")
    ( cd "$WWW_DIR" && exec openssl s_server -accept "$1" -naccept 60 \
        -cert "$2" -key "$3" -cert_chain "$4" -tls1_3 \
        -ciphersuites "$suite" "${go[@]}" -HTTP ) \
        >"$WWW_DIR/chain-$1.log" 2>&1 &
    echo $!
}

if [ "$CHAIN_OK" -eq 1 ]; then
    info "[server] starting authenticated ECDSA chain server on 127.0.0.1:${AUTH_PORT}"
    AUTH_PID="$(start_chain_server "$AUTH_PORT" "$CHAIN_DIR/leaf.crt" "$CHAIN_DIR/leaf.key" "$CHAIN_DIR/int.crt" TLS_CHACHA20_POLY1305_SHA256 X25519)"
    info "[server] starting untrusted-root server on 127.0.0.1:${UNTRUST_PORT}"
    UNTRUST_PID="$(start_chain_server "$UNTRUST_PORT" "$CHAIN_DIR/uleaf.crt" "$CHAIN_DIR/uleaf.key" "$CHAIN_DIR/uint.crt")"
    info "[server] starting broken-chain server on 127.0.0.1:${BROKEN_PORT}"
    BROKEN_PID="$(start_chain_server "$BROKEN_PORT" "$CHAIN_DIR/brokenleaf.crt" "$CHAIN_DIR/leaf.key" "$CHAIN_DIR/int.crt")"
    info "[server] starting wrong-name server on 127.0.0.1:${WRONG_PORT}"
    WRONG_PID="$(start_chain_server "$WRONG_PORT" "$CHAIN_DIR/leafwrong.crt" "$CHAIN_DIR/leafwrong.key" "$CHAIN_DIR/int.crt")"
    info "[server] starting AES-128-GCM TLS 1.3 server on 127.0.0.1:${AES_PORT}"
    AES_PID="$(start_chain_server "$AES_PORT" "$CHAIN_DIR/leaf.crt" "$CHAIN_DIR/leaf.key" "$CHAIN_DIR/int.crt" TLS_AES_128_GCM_SHA256)"
    info "[server] starting AES-128-CCM TLS 1.3 server on 127.0.0.1:${CCM_PORT}"
    CCM_PID="$(start_chain_server "$CCM_PORT" "$CHAIN_DIR/leaf.crt" "$CHAIN_DIR/leaf.key" "$CHAIN_DIR/int.crt" TLS_AES_128_CCM_SHA256)"
    info "[server] starting P-384 ECDHE TLS 1.3 server on 127.0.0.1:${P384_PORT}"
    P384_PID="$(start_chain_server "$P384_PORT" "$CHAIN_DIR/leaf.crt" "$CHAIN_DIR/leaf.key" "$CHAIN_DIR/int.crt" TLS_CHACHA20_POLY1305_SHA256 P-384)"
    for p in "$AUTH_PID" "$UNTRUST_PID" "$BROKEN_PID" "$WRONG_PID" "$AES_PID" "$P384_PID" "$CCM_PID"; do
        disown "$p" 2>/dev/null || true
    done
    if [ "$OCSP_OK" -eq 1 ] && command -v go >/dev/null 2>&1; then
        cat "$CHAIN_DIR/leaf.crt" "$CHAIN_DIR/int.crt" > "$CHAIN_DIR/ocsp-chain.crt"
        if go build -o "$WWW_DIR/ocsp-test-server" "$ROOT/scripts/ocsp-test-server.go" \
            >"$WWW_DIR/ocsp-build.log" 2>&1; then
            "$WWW_DIR/ocsp-test-server" "$OCSP_PORT" \
                "$CHAIN_DIR/ocsp-chain.crt" "$CHAIN_DIR/leaf.key" "$CHAIN_DIR/leaf-ocsp.der" \
                >"$WWW_DIR/ocsp-server.log" 2>&1 &
            OCSP_PID=$!
            disown "$OCSP_PID" 2>/dev/null || true
        else
            red "[server] Go OCSP server build failed"
        fi
    else
        red "[server] Go is unavailable; the OCSP QEMU gate cannot start its server"
    fi
    # Local TLS 1.3 server that requires the broker-injected Authorization header
    # and returns a marker without ever echoing the token.
    cat "$CHAIN_DIR/leaf.crt" "$CHAIN_DIR/int.crt" > "$CHAIN_DIR/broker-chain.crt"
    python3 "$ROOT/scripts/broker-test-server.py" \
        --port "$BROKER_PORT" --cert "$CHAIN_DIR/broker-chain.crt" \
        --key "$CHAIN_DIR/leaf.key" --token "s3cr3t-token-value" \
        --count 8 --log "$WWW_DIR/broker.log" \
        >"$WWW_DIR/broker-server.log" 2>&1 &
    BROKER_PID=$!
    disown "$BROKER_PID" 2>/dev/null || true
fi

cleanup() {
    kill "$HTTP_PID" >/dev/null 2>&1
    [ -n "$CHUNKED_PID" ] && kill "$CHUNKED_PID" >/dev/null 2>&1
    [ -n "$REDIRECT_PID" ] && kill "$REDIRECT_PID" >/dev/null 2>&1
    [ -n "$HTTPS_PID" ] && kill "$HTTPS_PID" >/dev/null 2>&1
    for p in "$AUTH_PID" "$UNTRUST_PID" "$BROKEN_PID" "$WRONG_PID" "$AES_PID" "$P384_PID" "$CCM_PID"; do
        [ -n "$p" ] && kill "$p" >/dev/null 2>&1
    done
    [ -n "$BROKER_PID" ] && kill "$BROKER_PID" >/dev/null 2>&1
    [ -n "$OCSP_PID" ] && kill "$OCSP_PID" >/dev/null 2>&1
    rm -f "$OUT"
    rm -rf "$WWW_DIR"
    [ -n "$CHAIN_DIR" ] && rm -rf "$CHAIN_DIR"
}
trap cleanup EXIT

# Wait until both servers actually accept connections (bounded).
wait_port() {
    local port="$1"
    for _ in $(seq 1 50); do
        if python3 - "$port" <<'PY' 2>/dev/null
import socket, sys
s = socket.socket()
s.settimeout(0.2)
s.connect(("127.0.0.1", int(sys.argv[1])))
s.close()
PY
        then return 0; fi
        sleep 0.1
    done
    return 1
}

# A real TLS 1.3 + HTTP readiness probe for the Go OCSP server. A plain TCP
# connect is not enough: it can succeed before the TLS process is usable.
wait_ocsp_http() {
    for _ in $(seq 1 100); do
        if python3 - "$1" "$CHAIN_DIR/root.crt" <<'PY' >/dev/null 2>&1
import socket, ssl, sys
ctx = ssl.create_default_context(cafile=sys.argv[2])
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=0.5)
with ctx.wrap_socket(s, server_hostname="aurora.local") as ss:
    ss.sendall(b"GET / HTTP/1.0\r\nHost: aurora.local\r\n\r\n")
    if b"200" not in ss.recv(100):
        raise SystemExit(1)
PY
        then return 0; fi
        sleep 0.1
    done
    return 1
}
wait_port "$HTTP_PORT"
wait_port "$REDIRECT_PORT"
[ "$HTTPS_OK" -eq 1 ] && wait_port "$HTTPS_PORT"
if [ "$CHAIN_OK" -eq 1 ]; then
    wait_port "$AUTH_PORT"
    wait_port "$UNTRUST_PORT"
    wait_port "$BROKEN_PORT"
    wait_port "$WRONG_PORT"
    wait_port "$AES_PORT"
    wait_port "$P384_PORT"
    wait_port "$CCM_PORT"
    # Avoid wait_port here: a plain TCP probe would spend a server connection
    # before the actual request. The server appends ready when it is listening.
    for _ in $(seq 1 50); do
        grep -q '^ready$' "$WWW_DIR/broker.log" 2>/dev/null && break
        sleep 0.1
    done
    if [ -n "$OCSP_PID" ] && ! wait_ocsp_http "$OCSP_PORT"; then
        red "[server] Go OCSP server did not answer a TLS 1.3 HTTP probe"
        tail -20 "$WWW_DIR/ocsp-server.log" 2>/dev/null || true
    fi
fi

# Signed ephemeral bundle fixture: the code is the same write/yield/exit EL0
# program as the runtime demo; the signature covers code, data, lengths, entry and the time window.
BUNDLE_SIG=""; BUNDLE_CODE=""; BUNDLE_DATA=""; BUNDLE_BAD_SIG=""; BUNDLE_OK=0
BUNDLE_STALE_OK=0; BUNDLE_STALE_SIG=""; BUNDLE_STALE_CODE=""; BUNDLE_STALE_DATA=""; BUNDLE_STALE_NOT_BEFORE=0; BUNDLE_STALE_NOT_AFTER=0
# Nine distinct valid bundles: eight fill the replay table, the ninth must be
# rejected as table-full. Generated in a loop with distinct validity windows.
BUNDLE_REPLAY_OK=1
BUNDLE_REPLAY_ARGS=()
BUNDLE_REPLAY_NOW=$(date +%s)
for _i in 0 1 2 3 4 5 6 7 8; do
    if BUNDLE_REPLAY_OUT="$(AURORA_BUNDLE_NOW=$((BUNDLE_REPLAY_NOW + _i)) python3 "$ROOT/scripts/make-bundle-fixture.py" 2>/dev/null)"; then
        eval "$BUNDLE_REPLAY_OUT"
        BUNDLE_REPLAY_ARGS+=("$BUNDLE_NOT_BEFORE $BUNDLE_NOT_AFTER $BUNDLE_SIG $BUNDLE_CODE $BUNDLE_DATA")
    else
        BUNDLE_REPLAY_OK=0
        break
    fi
done
if BUNDLE_STALE_OUT="$(AURORA_BUNDLE_NOW=$(( $(date +%s) - 3600 )) python3 "$ROOT/scripts/make-bundle-fixture.py" 2>/dev/null)"; then
    eval "$BUNDLE_STALE_OUT"
    BUNDLE_STALE_SIG="$BUNDLE_SIG"; BUNDLE_STALE_CODE="$BUNDLE_CODE"; BUNDLE_STALE_DATA="$BUNDLE_DATA"
    BUNDLE_STALE_NOT_BEFORE="$BUNDLE_NOT_BEFORE"; BUNDLE_STALE_NOT_AFTER="$BUNDLE_NOT_AFTER"
    BUNDLE_STALE_OK=1
fi
if BUNDLE_OUT="$(python3 "$ROOT/scripts/make-bundle-fixture.py" 2>/dev/null)"; then
    eval "$BUNDLE_OUT"
    # Flip a real byte (not just force the first two chars to 00): the previous
    # form produced an unchanged, valid signature whenever it already began 00.
    BUNDLE_BAD_SIG="$(python3 -c 'import sys; s=sys.argv[1]; print("%02x" % (int(s[:2], 16) ^ 1) + s[2:])' "$BUNDLE_SIG")"
    BUNDLE_OK=1
fi

info "[2/3] booting in QEMU (timeout ${TIMEOUT_SECS}s)"

# The scripted UART session. Built line by line so the multi-line Kindling
# `compute` program (ended by a lone '.') and its literal '%' operators survive.
shell_script() {
    printf 'help\n'
    printf 'session start\n'
    printf 'vault put api-key s3cr3t-token-value\n'
    printf 'vault get api-key\n'
    printf 'run hello\n'
    printf 'run sum 1000\n'
    # Unbounded-work DoS gate: a native run task must never hang the single core on
    # a huge argument. `run sum <u64::MAX>` used to spin forever in native EL1 code.
    # It must now return promptly with the closed-form wrapping answer, and the
    # shell must keep answering afterward. A malformed argument must error cleanly.
    printf 'run sum 18446744073709551615\n'
    printf 'run sum notanumber\n'
    printf 'run sum 100\n'
    printf 'compute 1000 + 7\n'
    printf 'vault list\n'
    # Parameterized compute: two different inputs -> two different outputs.
    printf 'compute 40 + 2\n'
    printf 'compute 6 * 7 - 1\n'
    # Connectivity: grant the revocable network cap and round-trip a task.
    printf 'cap net\n'
    printf 'net aurora-agent-task-01\n'
    # Transport + resolver: a real HTTP/1.0 GET over TCP against the local host
    # server (10.0.2.2 is the QEMU user-net host alias), and a best-effort live
    # DNS lookup via the built-in nameserver at 10.0.2.3.
    printf 'fetch http://10.0.2.2:%s/collatz.txt\n' "$HTTP_PORT"
    # HTTP/1.1 response encoded with Transfer-Encoding: chunked and a trailer.
    printf 'fetch http://10.0.2.2:%s/chunked\n' "$CHUNKED_PORT"
    # One bounded POST; the echo server checks method, Content-Type and length.
    printf 'post http://10.0.2.2:%s/post AURORA-POST-BODY-Zx9Q\n' "$CHUNKED_PORT"
    printf 'send PUT http://10.0.2.2:%s/post AURORA-POST-BODY-Zx9Q\n' "$CHUNKED_PORT"
    printf 'send DELETE http://10.0.2.2:%s/post AURORA-POST-BODY-Zx9Q\n' "$CHUNKED_PORT"
    printf 'send POST http://10.0.2.2:%s%s AURORA-POST-BODY-Zx9Q\n' "$CHUNKED_PORT" "$LONG_POST_PATH"
    printf 'fetch -L http://10.0.2.2:%s/start\n' "$REDIRECT_PORT"
    printf 'fetch -L http://10.0.2.2:%s/loop\n' "$REDIRECT_PORT"
    printf 'fetch -L http://10.0.2.2:%s/loop\n' "$REDIRECT_PORT"
    # TLS 1.3 AUTHENTICATED gate: a plain (no -k) https fetch against the local
    # ECDSA chain server. The chain must verify to the embedded root, the ECDSA
    # CertificateVerify must verify against the leaf, the host name must match the
    # IP SAN, and the fetch must return the payload at validation level
    # "authenticated". Then the negotiated-parameter dump.
    if [ "$CHAIN_OK" -eq 1 ]; then
        printf 'fetch https://10.0.2.2:%s/secure.txt\n' "$AUTH_PORT" "$P384_PORT"
        printf 'fetch https://10.0.2.2:%s/secure.txt\n' "$AES_PORT"
        printf 'fetch https://10.0.2.2:%s/secure.txt\n' "$CCM_PORT"
        printf 'fetch --require-ocsp https://10.0.2.2:%s/secure.txt\n' "$OCSP_PORT"
        printf 'fetch --require-ocsp https://10.0.2.2:%s/secure.txt\n' "$AES_PORT"
        printf 'compute 200 + 4\n'
        printf 'tlsinfo https://10.0.2.2:%s/secure.txt\n' "$AUTH_PORT"
        # Rejection cases: each must fail cleanly with a clear reason and leave the
        # shell alive (a distinctive compute answers after each).
        printf 'fetch https://10.0.2.2:%s/secure.txt\n' "$UNTRUST_PORT"
        printf 'compute 200 + 1\n'
        printf 'fetch https://10.0.2.2:%s/secure.txt\n' "$BROKEN_PORT"
        printf 'compute 200 + 2\n'
        printf 'fetch https://10.0.2.2:%s/secure.txt\n' "$WRONG_PORT"
        printf 'compute 200 + 3\n'
        # Host-bound secret use. Before the grant the request is denied without a
        # connection; after it the kernel injects Authorization and returns only
        # the response; after revoke it is denied again.
        printf 'fetch-with api-key https://10.0.2.2:%s/broker\n' "$BROKER_PORT"
        printf 'vault grant api-key 10.0.2.2:%s /broker\n' "$BROKER_PORT"
        printf 'fetch-with api-key https://10.0.2.2:%s/other\n' "$BROKER_PORT"
        printf 'fetch-with api-key https://10.0.2.2:%s/broker\n' "$BROKER_PORT"
        printf 'vault grant api-key 10.0.2.2:%s /broker 1\n' "$BROKER_PORT"
        printf 'fetch-with api-key https://10.0.2.2:%s/broker\n' "$BROKER_PORT"
        printf 'vault revoke api-key\n'
        printf 'fetch-with api-key https://10.0.2.2:%s/broker\n' "$BROKER_PORT"
    fi
    if [ "$BUNDLE_OK" -eq 1 ]; then
        # Valid signed bundle, then a corrupted signature, then exact replay.
        printf 'bundle %s %s %s %s %s\n' "$BUNDLE_NOT_BEFORE" "$BUNDLE_NOT_AFTER" "$BUNDLE_SIG" "$BUNDLE_CODE" "$BUNDLE_DATA"
        printf 'bundle %s %s %s %s %s\n' "$BUNDLE_NOT_BEFORE" "$BUNDLE_NOT_AFTER" "$BUNDLE_BAD_SIG" "$BUNDLE_CODE" "$BUNDLE_DATA"
        printf 'bundle %s %s %s %s %s\n' "$BUNDLE_NOT_BEFORE" "$BUNDLE_NOT_AFTER" "$BUNDLE_SIG" "$BUNDLE_CODE" "$BUNDLE_DATA"
        if [ "$BUNDLE_STALE_OK" -eq 1 ]; then
            printf 'bundle %s %s %s %s %s\n' "$BUNDLE_STALE_NOT_BEFORE" "$BUNDLE_STALE_NOT_AFTER" "$BUNDLE_STALE_SIG" "$BUNDLE_STALE_CODE" "$BUNDLE_STALE_DATA"
        fi
        printf 'bundle %s %s %s %s %s\n' "$BUNDLE_CAP_NOT_BEFORE" "$BUNDLE_CAP_NOT_AFTER" "$BUNDLE_CAP_SIG" "$BUNDLE_CAP_CODE" "$BUNDLE_CAP_DATA"
    fi
    # -k insecure self-test against the self-signed Ed25519 server: the full
    # handshake and record layer still run and return the payload.
    if [ "$HTTPS_OK" -eq 1 ]; then
        printf 'fetch -k https://10.0.2.2:%s/secure.txt\n' "$HTTPS_PORT"
    fi
    printf 'fetch https://example.com/\n'
    # Google's chain uses an RSA SHA-256 path and a P-256 leaf, so it exercises
    # the public anchor bundle end to end when the host has internet access.
    printf 'fetch https://google.com/\n'
    printf 'resolve example.com\n'
    # Multi-line Kindling program: sum of primes below 1000 (=76127), then
    # factor 561 and check Korselt's criterion (Carmichael number).
    printf 'compute\n'
    printf 'fn isprime(n){ if(n<2){return false;} let i=2; while(i*i<=n){ if(n%%i==0){return false;} i=i+1; } return true; }\n'
    printf 'let s=0; let k=2; while(k<1000){ if(isprime(k)){ s=s+k; } k=k+1; } print s;\n'
    printf 'let n=561; let carm=1; if(isprime(n)){carm=0;}\n'
    printf 'let m=n; let p=2; while(p<=m){ if(m%%p==0){ print p; let e=0; while(m%%p==0){m=m/p; e=e+1;} if(e>1){carm=0;} if((n-1)%%(p-1)!=0){carm=0;} } p=p+1; }\n'
    printf 'if(carm==1){ print "561 is a Carmichael number"; } else { print "561 is NOT Carmichael"; }\n'
    printf '.\n'
    # Resource isolation: two hostile compute programs that must NOT crash the
    # kernel. Unbounded recursion trips the call-depth cap; an ever-growing value
    # trips the heap cap. Each returns a clean Kindling runtime error, the scratch
    # is scrubbed, and the shell keeps running.
    printf 'compute fn r(n){ return r(n+1); } r(0)\n'
    printf 'compute\n'
    printf 'let s="x"; let i=0; while(i<10000000){ s=s+s; i=i+1; } print s;\n'
    printf '.\n'
    # Proof the shell survived both hostile programs: a normal compute still
    # answers with a distinctive result (123 + 456 = 579).
    printf 'compute 123 + 456\n'
    # Total-budget arenas the old per-GC-heap guard never counted. Each of these
    # grew an allocation OUTSIDE the GC object heap until the global 4 MiB kernel
    # heap was exhausted and the kernel panic-halted. They must now trip the total
    # per-run budget cleanly, leaving the shell alive.
    # Finding A: deep recursion where each frame keeps many locals live on the VM
    # value stack. The value-stack bytes now count toward the budget, so this trips
    # the memory ceiling well before the 4 MiB heap OOMs. Distinct 700+77=777 after.
    A_LOCALS="$(python3 -c "print(''.join('let v%d=n;'%i for i in range(40)))")"
    A_SUM="$(python3 -c "print('+'.join('v%d'%i for i in range(40)))")"
    printf 'compute\n'
    printf 'fn r(n){ %s return r(%s+1); }\n' "$A_LOCALS" "$A_SUM"
    printf 'r(0);\n'
    printf '.\n'
    printf 'compute 700 + 77\n'
    # Finding B: a plain print inside a while loop grows the run output string
    # (flushed only after the run). The output is now capped and truncated with a
    # notice instead of growing without bound, so the shell survives. 800+88=888.
    printf 'compute\n'
    printf 'let i=0; while(i<200000){ print "spam"; i=i+1; } print "loopdone";\n'
    printf '.\n'
    printf 'compute 800 + 88\n'
    # Call-arity check: calling a function with the wrong number of arguments must
    # return a clean Kindling runtime error, never panic the VM with an out-of-
    # bounds value-stack read (too few args) and never silently read a stale slot
    # for a missing argument (an info leak). A distinctive normal compute answers
    # after each, proving the shell stayed alive.
    # Too few args: used to index past the value stack and halt the kernel.
    printf 'compute fn f(a){return a;} return f();\n'
    printf 'compute 909 + 90\n'
    # Missing one arg: used to return 18 by reading a stale slot for the missing b.
    printf 'compute fn f(a,b){return a+b;} return f(9);\n'
    printf 'compute 900 + 19\n'
    # Too many args: exact-match arity means over-supply is a consistent error too.
    printf 'compute fn g(){return 42;} return g(1,2,3);\n'
    printf 'compute 800 + 41\n'
    # A local function named inside its own body must be a compile error. It once
    # captured a not-yet-bound slot and indexed past the VM stack (found by fuzzing).
    printf 'compute fn f(){ fn g(){ g; } g; } f();\n'
    printf 'compute 500 + 447\n'
    # Parser recursion bound: a deeply nested program (20000 nested '(' then,
    # separately, 20000 nested '!') must trip the parser nesting cap and return a
    # clean compile error BEFORE the native kernel stack overflows into a data
    # abort. Fed as multi-line compute programs so no single UART line is huge.
    printf 'compute\n'
    for _ in $(seq 1 4); do printf '%s\n' "$(repeat_char '(' 500)"; done
    printf '1;\n'
    printf '.\n'
    printf 'compute\n'
    for _ in $(seq 1 4); do printf '%s\n' "$(repeat_char '!' 500)"; done
    printf 'true;\n'
    printf '.\n'
    # Proof the shell survived the deep-nesting programs: a distinctive result
    # (111 + 222 = 333).
    printf 'compute 111 + 222\n'
    # Uniform parser recursion bound across EVERY production. Each hostile shape
    # below (deep right-assoc assignment, nested blocks, nested if, nested while,
    # a deep call chain, and a long binary-operator chain) must trip the shared
    # nesting bound and return a clean compile error, with NO data abort, panic,
    # or halt. Each is fed thousands of levels deep, far past the 512 cap and past
    # the depth at which the kernel used to overflow, yet kept under the total
    # program-size cap so the lexer never OOMs before the parser bound engages.
    # Assignment and blocks are also fed single-line. After EACH shape a
    # distinctive normal compute must still answer, proving the shell stayed alive.
    # deep right-associative assignment.
    printf 'compute %s1;\n' "$(repeat_str 'a=' 800)"
    printf 'compute\n'
    for _ in $(seq 1 4); do printf '%s\n' "$(repeat_str 'a=' 500)"; done
    printf '1;\n'
    printf '.\n'
    printf 'compute 10 + 1\n'
    # nested blocks.
    printf 'compute %s%s\n' "$(repeat_char '{' 1500)" "$(repeat_char '}' 1500)"
    printf 'compute\n'
    for _ in $(seq 1 4); do printf '%s\n' "$(repeat_char '{' 500)"; done
    for _ in $(seq 1 4); do printf '%s\n' "$(repeat_char '}' 500)"; done
    printf '.\n'
    printf 'compute 10 + 2\n'
    # nested if.
    printf 'compute\n'
    for _ in $(seq 1 4); do printf '%s\n' "$(repeat_str 'if(1){' 500)"; done
    for _ in $(seq 1 4); do printf '%s\n' "$(repeat_char '}' 500)"; done
    printf '.\n'
    printf 'compute 10 + 3\n'
    # nested while.
    printf 'compute\n'
    for _ in $(seq 1 3); do printf '%s\n' "$(repeat_str 'while(1){' 500)"; done
    for _ in $(seq 1 3); do printf '%s\n' "$(repeat_char '}' 500)"; done
    printf '.\n'
    printf 'compute 10 + 4\n'
    # deep call chain f(f(f(...))).
    printf 'compute\n'
    for _ in $(seq 1 4); do printf '%s\n' "$(repeat_str 'f(' 500)"; done
    printf '1\n'
    for _ in $(seq 1 4); do printf '%s\n' "$(repeat_char ')' 500)"; done
    printf ';\n'
    printf '.\n'
    printf 'compute 10 + 5\n'
    # long binary-operator chain: each operator deepens the left-nested tree, so it
    # trips the same bound rather than building a tree too deep to compile or drop.
    printf 'compute\n'
    printf '1\n'
    for _ in $(seq 1 4); do printf '%s\n' "$(repeat_str '+1' 500)"; done
    printf ';\n'
    printf '.\n'
    printf 'compute 10 + 6\n'
    # Total program budget: a huge but shallow program (over the 16 KiB program
    # cap across many lines) must hit "program too large" cleanly, never OOM.
    printf 'compute\n'
    for _ in $(seq 1 60); do printf '%s\n' "$(repeat_char '1' 400)"; done
    printf '.\n'
    printf 'compute 10 + 7\n'
    # Amnesia of network buffers: fetch the local payload, take a fingerprint of
    # the REAL fetched bytes, wipe, then prove that exact fingerprint is gone from
    # the whole network scratch region. Deterministic against the local server.
    # Use only a host-scoped grant for this one, proving netamnesia does not need
    # (or silently rely on) broad CAP_NET.
    printf 'session start\n'
    printf 'cap net host 10.0.2.2:%s\n' "$HTTP_PORT"
    printf 'netamnesia http://10.0.2.2:%s/collatz.txt\n' "$HTTP_PORT"
    # The http netamnesia wiped and tore the session down; start a fresh one to
    # prove the same for a decrypted TLS 1.3 body (the bytes arrive encrypted on
    # the wire and are scrubbed as plaintext from the netbuf region).
    if [ "$HTTPS_OK" -eq 1 ]; then
        printf 'session start\n'
        printf 'cap net\n'
        printf 'netamnesia -k https://10.0.2.2:%s/secure.txt\n' "$HTTPS_PORT"
    fi
    # Best-effort: the same real-bytes proof against a real URL over the live
    # internet. If offline it prints a resolve/fetch failure and is not a gate.
    printf 'session start\n'
    printf 'cap net\n'
    printf 'netamnesia http://example.com/\n'
    printf 'wipe\n'
    # End-to-end wipe lifecycle through the actual shell input path. `echo` puts
    # the sentinel in command history (vault put is redacted there), and the
    # residue probe takes a hex encoding so its own command line is not the needle.
    printf 'session start\n'
    printf 'echo Zx9Q-SECRET-WIPE-7f3a9c\n'
    printf 'residue 5a7839512d5345435245542d574950452d376633613963\n'
    printf 'wipe\n'
    printf 'residue 5a7839512d5345435245542d574950452d376633613963\n'
    # Dedicated-stack regression: the shell is now running on the dedicated wipe
    # stack. Leave a distinctive DNS name in a query buffer there, then an
    # active-session `session start` drives the internal wipe path. It must scrub
    # the dedicated stack's free region too.
    printf 'session start\n'
    printf 'cap net\n'
    printf 'resolve Zx9Q-WIPE-STACK-RESIDUE-SECRET.invalid\n'
    printf 'residue 5a7839512d574950452d535441434b2d524553494455452d534543524554\n'
    printf 'session start\n'
    printf 'residue 5a7839512d574950452d535441434b2d524553494455452d534543524554\n'
    printf 'session start\n'
    printf 'compute 11 + 33\n'
    # Host-scoped network capability: no broad CAP_NET in this fresh session.
    # Initial and wrong-port fetch are denied; one exact grant allows it; revoke
    # removes it again, and a wrong port never reaches the network.
    printf 'net scoped-before-grant\n'
    printf 'resolve bad@name\n'
    printf 'tlsinfo https://10.0.2.2:%s/secure.txt\n' "$AUTH_PORT"
    printf 'fetch http://10.0.2.2:%s/scoped.txt\n' "$HTTP_PORT"
    printf 'cap net host 10.0.2.2:%s\n' "$HTTP_PORT"
    printf 'fetch http://10.0.2.2:%s/scoped.txt\n' "$HTTP_PORT"
    printf 'net scoped-icmp\n'
    # A grant to the same host on another port must not authorize TLS to
    # $AUTH_PORT; the exact host:port grant does.
    printf 'tlsinfo https://10.0.2.2:%s/secure.txt\n' "$AUTH_PORT"
    printf 'cap net host 10.0.2.2:%s\n' "$AUTH_PORT"
    printf 'tlsinfo https://10.0.2.2:%s/secure.txt\n' "$AUTH_PORT"
    printf 'fetch http://10.0.2.2:1/scoped.txt\n'
    printf 'cap revoke net\n'
    printf 'fetch http://10.0.2.2:%s/scoped.txt\n' "$HTTP_PORT"
    printf 'tlsinfo https://10.0.2.2:%s/secure.txt\n' "$AUTH_PORT"
    printf 'net scoped-after-revoke\n'
    printf 'ps\n'
    printf 'uptime\n'
    printf 'mem\n'
    printf 'echo hello from aurora\n'
    printf 'exit\n'
}
shell_script | \
    run_with_timeout "$TIMEOUT_SECS" \
        "$QEMU" -M virt -cpu max -m 512 -nographic \
        -global virtio-mmio.force-legacy=false \
        -netdev user,id=n0 -device virtio-net-device,netdev=n0 \
        -kernel "$ELF" >"$OUT" 2>&1
QEMU_RC=$?

echo "----------------------------------------------------------------"
cat "$OUT"
echo "----------------------------------------------------------------"
info "QEMU exit code: $QEMU_RC"

info "[3/3] asserting boot markers"
FAIL=0

require() { # description, pattern
    if grep -qF -- "$2" "$OUT"; then
        green "  ok   $1"
    else
        red   "  MISS $1  (expected to find: $2)"
        FAIL=1
    fi
}

refute() { # description, pattern
    if grep -qE "$2" "$OUT"; then
        red   "  BAD  $1  (unexpected: $2)"
        FAIL=1
    else
        green "  ok   $1"
    fi
}

require "boot banner"            "Aurora aarch64 kernel"
require "MMU enabled"            "MMU enabled"
require "dedicated wipe guard unmapped" "dedicated wipe guard page is unmapped"
require "kernel heap allocator"  "[heap]"
require "physical frame alloc"   "[frames]"
require "timer IRQ fired"        "[timer]"
require "task A ran"             "[task-A]"
require "task B ran"             "[task-B]"
require "syscall round-trip"     "[syscall] write ok"
require "interactive shell"      "aurora shell commands"

# Amnesic / encrypted / wipe: the Tails-for-agents headline proofs.
require "agent session starts"   "[session] started"
require "vault encrypts (ct)"    "bytes ciphertext:"
require "vault round-trip"       "get 'api-key' -> \"s3cr3t-token-value\""
require "agent task ran"         "hello from an ephemeral agent task"
require "wipe measured"          "[wipe] scrubbed"
require "wipe timed in cycles"   "cycles"
require "no persistence"         "durable writes this session: 0"
require "AMNESIA PROOF"          "[amnesia] PASS:"

# Privacy hardening: real entropy source, and the kernel stack is scrubbed so a
# decrypted vault secret does not survive a wipe on the stack.
require "hardware entropy source"  "[entropy] source: RNDR (ARMv8.5 hardware RNG)"
require "wipe covers heap+stack"   "key+vault+frames+net+heap+stack"
require "kernel stack scrubbed"    "post-wipe kernel-stack scan: sentinel plaintext appears 0 times"
require "ordinary wipe scrubs heap" "post-wipe heap scan: sentinel plaintext appears 0 times across"

# End-to-end shell-path residue proof: before the wipe the typed secret must be
# observable (at minimum in the static history); after it the scanner must
# report total=0 across vault, frames, netbuf, heap, scanned stacks and history.
if awk '
    /^\[residue\]/ { n++; if (n == 1 && $0 ~ /history=[1-9]/) pre=1; if (n == 2 && $0 ~ /total=0([^0-9]|$)/) post=1 }
    END { exit !(pre && post) }
' "$OUT"; then
    green "  ok   shell wipe residue: typed secret present before, zero everywhere after"
else
    red "  MISS shell wipe residue: expected history present before and total=0 after"
    FAIL=1
fi
if awk '
    /^\[residue\]/ { n++; if (n == 3 && $0 ~ /wipe_stack=[1-9]/) pre=1; if (n == 4 && $0 ~ /total=0([^0-9]|$)/) post=1 }
    END { exit !(pre && post) }
' "$OUT"; then
    green "  ok   dedicated stack internal wipe residue present before and zero after"
else
    red "  MISS dedicated stack internal wipe residue evidence"
    FAIL=1
fi
require "shell alive after full wipe" "-> 44"

# Compute: the embedded Kindling interpreter, gated by CAP_COMPUTE.
require "compute runs in-session"  "of Kindling in-session (CAP_COMPUTE"
require "parameterized run sum"    "sum(1..=1000) = 500500"
# Unbounded-work DoS: `run sum <u64::MAX>` returns the closed-form wrapping answer
# promptly instead of hanging the core, a malformed argument errors cleanly, the
# normal small case is unchanged, and the shell keeps answering afterward.
require "run sum huge returns"     "sum(1..=18446744073709551615) = 9223372036854775808"
require "run sum malformed errors" "argument too large or invalid"
require "run sum 100 still 5050"   "sum(1..=100) = 5050"
require "shell alive after huge sum" "-> 1007"
require "compute arg 40+2"         "-> 42"
require "compute arg 6*7-1"        "-> 41"
require "primes below 1000 sum"    "76127"
require "561 Carmichael verdict"   "561 is a Carmichael number"

# Resource isolation: a hostile compute program must error cleanly and leave the
# kernel and shell alive. Unbounded recursion hits the call-depth cap; an
# ever-growing value hits the heap cap. Then a normal compute must still answer.
require "recursion limit trips"    "[compute] error: recursion limit exceeded"
require "heap limit trips"         "[compute] error: compute memory limit exceeded"
require "shell alive after crash"  "-> 579"

# Total-budget arenas that used to escape the guard (value stack + output).
# Finding A: deep-locals recursion trips the total budget (value-stack bytes now
# counted) instead of OOMing the kernel, and the shell answers 777 afterward.
require "value-stack budget trips"   "[compute] error: compute memory limit exceeded"
require "shell alive after locals"   "-> 777"
# Finding B: a print loop's output is capped and truncated with a notice rather
# than growing until the kernel heap OOMs, and the shell answers 888 afterward.
require "output cap truncates loop"  "output truncated"
require "shell alive after prints"   "-> 888"

# Call-arity check: wrong argument counts return a clean runtime error instead of
# panicking the VM (too few args) or silently reading a stale slot (missing arg).
# A distinctive normal compute answers after each, proving the shell stayed alive.
require "too-few-args clean error"   "[compute] error: wrong number of arguments (expected 1, got 0)"
require "shell alive after too-few"  "-> 999"
require "missing-arg clean error"    "[compute] error: wrong number of arguments (expected 2, got 1)"
refute "missing arg does not leak"   "-> 18"
require "shell alive after missing"  "-> 919"
require "too-many-args clean error"  "[compute] error: wrong number of arguments (expected 0, got 3)"
require "shell alive after too-many" "-> 841"
require "self-capture local fn rejected" "cannot read local 'g' in its own initializer"
require "shell alive after self-capture" "-> 947"

# Parser recursion bound: deeply nested '(' and '!' programs must be rejected with
# a clean "nesting too deep" compile error (no data abort, no halt), and the shell
# must still answer a normal command afterwards.
require "deep nesting rejected"      "nesting too deep"
require "shell alive after nesting"  "-> 333"

# Uniform recursion bound: each crashing shape returns a clean nesting/too-large
# error, and a distinctive normal compute answers after each, proving the shell
# survived that specific shape (no data abort, panic, or halt in between).
require "deep assignment survived"   "-> 11"
require "nested blocks survived"     "-> 12"
require "nested if survived"         "-> 13"
require "nested while survived"      "-> 14"
require "deep call chain survived"   "-> 15"
require "long binary chain survived" "-> 16"
# Total program budget: a huge shallow program is rejected cleanly, shell alive.
require "program too large rejected" "program too large"
require "shell alive after too-large" "-> 17"

# EL0 isolation: a user task makes a legit syscall, then faults trying to read
# the vault directly, and the kernel recovers instead of halting.
require "EL0 legit syscall works"  "EL0 user task ran a legit 'write' syscall"
require "EL0 faults on vault"      "EL0 fault: data abort"
require "EL0 access denied"        "DENIED: EL0 cannot read kernel/vault RAM"
require "per-task address-space isolation" "per-task AS separation PASS"
require "page-walk uaccess permissions"     "page-walk permission check PASS"
require "EL0 scheduler/yield/exit runtime" "[runtime] PASS: EL0 tasks ran via scheduler, yielded, exited, and slots were reused"
require "EL0 fault kills only the task"   "[runtime] PASS: faulty EL0 task was killed; kernel and scheduler continued"
require "EL0 FP/SIMD trap kills only the task" "[runtime] PASS: EL0 FP/SIMD access trapped and only that task was killed"
require "EL0 timer preempts busy loop"      "[runtime] PASS: EL0 busy loop was preempted by the timer and resumed"
require "EL0 syscall allowlist denies session_start" "[runtime] PASS: EL0 session_start was denied by the syscall allowlist"

# EL0 syscall pointer validation: an out-of-region pointer, an absurd length, and
# a bad pointer to a message-family syscall must all be rejected cleanly at EL1 as
# EFAULT (no fault, no panic), while the legit in-region write above still works.
require "EL0 bad pointer rejected"     "range outside user region"
require "EL0 absurd length rejected"   "length exceeds max"
require "EL0 msg-family ptr validated" "DENIED EL0 syscall 7"

# Connectivity: virtio-net comes up, negotiates VERSION_1, and does a real
# request/response round trip over QEMU user-net (ARP + ICMP echo).
require "virtio-net negotiated"    "negotiated VERSION_1"
require "NIC is up"                "[net] up: MAC"
require "ARP round trip"           "ARP reply: gateway is at"
require "ICMP echo round trip"     "round trip complete: sent a task and received the result back"

# Transport + resolver: a full TCP handshake + HTTP/1.0 GET against the local
# host server must return the exact known payload. This is the deterministic
# end-to-end proof of the UDP-free TCP path and the HTTP client.
require "HTTP GET status 200"      "HTTP status: 200"
require "fetch returned payload"   "$PAYLOAD"
require "HTTP/1.1 chunked body decoded" "CHUNKED-OK-Zx9Q"
require "HTTP/1.1 POST bounded body" "POST-OK-Zx9Q"
require "HTTP/1.1 PUT bounded body" "PUT-OK-Zx9Q"
require "HTTP/1.1 DELETE bounded body" "DELETE-OK-Zx9Q"
require "HTTP/1.1 near-max URL POST body" "POST-LONG-OK-Zx9Q"
require "fetch -L relative redirects"       "REDIRECT-OK-Zx9Q"
require "fetch -L redirect limit"         "[fetch] redirect limit reached (5 redirects)"
# Amnesia of fetched network bytes: a fingerprint of the REAL fetched bytes is
# present before the wipe and gone from the whole network scratch region after.
    require "returned wipe-frame probe scrubbed" "returned wipe-frame scrub: probe before 1 after 0 in-range true"
    require "dedicated wipe stack shell restart" "shell restarted on dedicated wipe stack (1048576 bytes)"
    require "wipe guard-band probe scrubbed" "gap before 1 after 0 in-range true"
require "netamnesia scrubs bytes"  "post-wipe scan: 0 nonzero bytes in "
require "netamnesia PASS"          "[netamnesia] PASS:"
check_netamnesia_command() {
    awk -v suffix="$1" -v tls="$2" '
        {sub(/\r$/, "")}
        /^aurora> / {
            if (active) exit
            active = index($0, "aurora> netamnesia ") == 1 && substr($0, length($0)-length(suffix)+1) == suffix
            next
        }
        active && /fetched over TLS 1.3/ { secure=1 }
        active && /real-body fingerprint present [1-9][0-9]* time.*before wipe/ { pre=1 }
        active && pre && /post-wipe scan: 0 nonzero bytes in [1-9][0-9]* network buffer bytes/ { post=1 }
        active && post && /^\[netamnesia\] PASS:/ { ok=1 }
        END { exit (ok && (!tls || secure)) ? 0 : 1 }
    ' "$OUT"
}
if check_netamnesia_command ":${HTTP_PORT}/collatz.txt" 0; then
    green "  ok   deterministic netamnesia used scoped grant only"
else
    red "  BAD  scoped netamnesia did not reach PASS"
    FAIL=1
fi

# TLS 1.3: the deterministic AUTHENTICATED gate. From inside Aurora, the
# from-scratch TLS client must complete a real TLS 1.3 handshake with the local
# ECDSA chain server, negotiate ChaCha20-Poly1305 + x25519, verify the presented
# chain (leaf -> intermediate) up to the embedded root public key, verify the
# ECDSA CertificateVerify against the leaf, match the host by the IP SAN, and
# return the exact known payload at validation level "authenticated". The three
# rejection cases (untrusted root, tampered chain signature, wrong name) must each
# fail the fetch cleanly with a clear reason while the shell keeps answering.
if [ "$CHAIN_OK" -eq 1 ]; then
    require "TLS 1.3 cipher suite"        "cipher suite: TLS_CHACHA20_POLY1305_SHA256"
    require "TLS AES-128-GCM cipher suite" "cipher suite: TLS_AES_128_GCM_SHA256"
    require "TLS AES-128-CCM cipher suite" "cipher suite: TLS_AES_128_CCM_SHA256"
    if awk -v target=":${P384_PORT}/secure.txt" -v body="$PAYLOAD" '
        /^aurora> / { here = index($0, "fetch https://") && index($0, target) }
        here && /key exchange group: secp384r1 \(0x0018\)/ { group++ }
        here && /validation level: authenticated/ { auth++ }
        here && /HTTP status: 200,/ { ok++ }
        here && index($0, "[fetch] body: " body) { response++ }
        END { exit !(group == 1 && auth == 1 && ok == 1 && response == 1) }
    ' "$OUT"; then
        green "  ok   TLS P-384 ECDHE authenticated fetch from P-384-only peer"
    else
        red "  BAD  TLS P-384 ECDHE authenticated exchange incomplete"
        FAIL=1
    fi
    require "scoped net host grant"         "[netcap] granted network access to 10.0.2.2:${HTTP_PORT}"
    require "scoped net fetch marker"       "SCOPED-NET-OK-Q8v3"
    require "scoped net wrong port denied"  "[net] denied: no network capability for 10.0.2.2:1"
    require "scoped net ICMP allowed"       "ICMP echo reply received: \"scoped-icmp\" (payload match: true)"
    require "invalid DNS hostname rejected" "[dns] bad hostname (expected DNS labels, max 253 bytes)"
    TLSINFO_OK=$(grep -cF -- "[tlsinfo] handshake ok, server answered HTTP 200" "$OUT" || true)
    if [ "$TLSINFO_OK" -eq 2 ]; then
        green "  ok   scoped tlsinfo allowed by exact host:port"
    else
        red "  BAD  scoped tlsinfo allowed (expected 2 successes: broad + scoped, saw ${TLSINFO_OK})"
        FAIL=1
    fi
    AUTH_DENIES=$(grep -cF -- "no network capability for 10.0.2.2:${AUTH_PORT}" "$OUT" || true)
    if [ "$AUTH_DENIES" -eq 3 ]; then
        green "  ok   scoped tlsinfo denied before grant, wrong port, after revoke"
    else
        red "  BAD  scoped tlsinfo denials (expected 3, saw ${AUTH_DENIES})"
        FAIL=1
    fi
    ICMP_DENIES=$(grep -cF -- "[net] denied: no host-scoped network capability for 10.0.2.2" "$OUT" || true)
    if [ "$ICMP_DENIES" -eq 2 ]; then
        green "  ok   scoped net command denied before grant and after revoke"
    else
        red "  BAD  scoped net command denials (expected 2, saw ${ICMP_DENIES})"
        FAIL=1
    fi
    SCOPED_DENIES=$(grep -cF -- "no network capability for 10.0.2.2:${HTTP_PORT}" "$OUT" || true)
    if [ "$SCOPED_DENIES" -eq 2 ]; then
        green "  ok   scoped net host revoked"
    else
        red "  BAD  scoped net host revoked (expected 2 denies before grant and after revoke, saw ${SCOPED_DENIES})"
        FAIL=1
    fi
    require "TLS 1.3 x25519 exchange"     "key exchange group: x25519"
    require "TLS ECDSA CertVerify scheme" "server CertificateVerify scheme: ecdsa_secp256r1_sha256"
    require "TLS leaf signature verified" "leaf signature verified: true"
    require "TLS OCSP staple verified"     "[tls] OCSP staple verified"
    require "TLS OCSP fetch payload"       "OCSP-OK-Zx9Q"
    require "TLS missing OCSP rejected"    "certificate rejected: OCSP response missing"
    require "shell alive after missing OCSP" "-> 204"
    require "TLS chain authenticated"     "validation level: authenticated"
    require "TLS cert subject parsed"     "certificate subject CN: aurora.local"
    require "authenticated fetch payload" "$PAYLOAD"
    require "reject untrusted root"       "certificate rejected: no path to an embedded trusted root"
    require "shell alive after untrusted" "-> 201"
    require "reject broken chain sig"     "certificate rejected: a chain signature did not verify"
    require "shell alive after broken"    "-> 202"
    require "reject wrong host name"      "certificate rejected: host name does not match certificate"
    require "shell alive after wrongname" "-> 203"
    require "broker denies before grant"  "no matching secret-use grant"
    require "broker grant recorded"       "[broker] granted 'api-key'"
    require "broker injected response"    "BROKER-OK-Zx9Q"
    require "broker response cap enforced" "[broker] denied: response exceeds grant byte cap of 1 bytes"
    require "broker revoked"              "[broker] revoked 'api-key'"
    DENIES=$(grep -c "no matching secret-use grant" "$OUT" || true)
    AUTHORIZED=$(grep -c '^authorized$' "$WWW_DIR/broker.log" 2>/dev/null || true)
    BAD_AUTH=$(grep -c '^denied$' "$WWW_DIR/broker.log" 2>/dev/null || true)
    BROKER_BODY=$(grep '^\[broker\] body:' "$OUT" | tail -1)
    if [ "$DENIES" -eq 3 ] && [ "$AUTHORIZED" -eq 2 ] && [ "$BAD_AUTH" -eq 0 ] \
        && ! printf '%s' "$BROKER_BODY" | grep -q "s3cr3t-token-value"; then
        green "  ok   broker: three policy denials, one delivered response + one cap-denied response, no secret in response"
    else
        red "  BAD  broker boundary (denies=$DENIES authorized=$AUTHORIZED bad_auth=$BAD_AUTH body='$BROKER_BODY')"
        FAIL=1
    fi
else
    red "  MISS authenticated TLS gate could not run (openssl or chain generation missing)"
    FAIL=1
fi
if [ "$BUNDLE_OK" -eq 1 ]; then
    require "bundle signature verified"    "[bundle] signature verified; EL0 task"
    require "bundle signed workload ran"    "[bundle] signed EL0 workload ran"
    require "bundle bad signature rejected" "[bundle] rejected: signature did not verify"
    require "bundle replay rejected"        "[bundle] rejected: this exact signed bundle was already used"
    require "bundle stale workload rejected" "[bundle] rejected: signed bundle is outside its validity window"
    require "bundle task lacks message capability" "[syscall] DENIED EL0 syscall 7: task lacks capability"
    require "bundle exit destroyed space"   "[bundle] workload exited; its EL0 address space was destroyed"
else
    red "  MISS signed bundle fixture could not be generated"
    FAIL=1
fi
# The -k insecure self-test against the self-signed Ed25519 server: the full
# handshake and record layer still run and return the payload.
if [ "$HTTPS_OK" -eq 1 ]; then
    require "insecure -k self-signed"   "insecure/pinned self-test mode"
    if check_netamnesia_command ":${HTTPS_PORT}/secure.txt" 1; then
        green "  ok   https netamnesia ran"
    else
        red "  BAD  https netamnesia missing positive control or full zero scan"
        FAIL=1
    fi
fi

python3 "$ROOT/scripts/live-results.py" "$OUT" || FAIL=1

require "clean shutdown"         "[shutdown] powering off"

# No crashes, and the amnesia proof must not have failed.
refute "no CPU exception"        "\*\*\* EXCEPTION"
refute "no panic"                "\[panic\]"
# A compute run must never reach the global allocator's failure path or halt the
# kernel: the total per-run budget trips first, so these must be absent entirely.
refute "no alloc-error handler"  "handle_alloc_error"
refute "no alloc failure"        "memory allocation of [0-9]+ bytes failed"
refute "no halt on compute"      "\*\*\* halted \*\*\*"
refute "no OOB value-stack read" "index out of bounds"
refute "amnesia did not fail"    "\[amnesia\] FAIL"
# The deterministic netamnesia runs are required above by their PASS markers.
# The optional live-internet run prints a FAIL when offline; do not turn that
# explicitly best-effort probe into a gate failure.

# Interleaving: a task-B line must appear before the last task-A line AND a
# task-A line before the last task-B line. That is only possible if the scheduler
# switched back and forth, i.e. the two tasks made interleaved progress.
firstA=$(grep -n "\[task-A\]" "$OUT" | head -1 | cut -d: -f1)
lastA=$(grep -n "\[task-A\]" "$OUT" | tail -1 | cut -d: -f1)
firstB=$(grep -n "\[task-B\]" "$OUT" | head -1 | cut -d: -f1)
lastB=$(grep -n "\[task-B\]" "$OUT" | tail -1 | cut -d: -f1)
if [ -n "$firstA" ] && [ -n "$firstB" ] && [ "$firstB" -lt "$lastA" ] && [ "$firstA" -lt "$lastB" ]; then
    green "  ok   tasks interleaved (scheduler preempts/switches)"
else
    red   "  MISS tasks did not interleave (A: $firstA..$lastA, B: $firstB..$lastB)"
    FAIL=1
fi

# Clean shutdown implies QEMU exited 0 (PSCI SYSTEM_OFF). A timeout is 124.
if [ "$QEMU_RC" -ne 0 ]; then
    red   "  MISS QEMU did not exit cleanly (rc=$QEMU_RC; 124 means timeout/hang)"
    FAIL=1
else
    green "  ok   QEMU exited 0"
fi

# --- Fault-path wipe gate -----------------------------------------------------
# A deliberate fatal EL1 fault must scrub session RAM and prove the planted secret
# is gone BEFORE it halts. This is a SEPARATE QEMU run because the fault handler
# halts the machine (it never reaches `exit`), so this run does not shut down
# cleanly and is expected to end on the watchdog timeout. Amnesia must hold even
# on a crash.
info "[fault-gate] separate QEMU run: a deliberate fatal EL1 fault must wipe before halt"
FOUT="$(mktemp)"
printf 'faulttest\n' | \
    run_with_timeout 25 \
        "$QEMU" -M virt -cpu max -m 512 -nographic \
        -global virtio-mmio.force-legacy=false \
        -netdev user,id=n0 -device virtio-net-device,netdev=n0 \
        -kernel "$ELF" >"$FOUT" 2>&1
echo "----------------------------------------------------------------"
cat "$FOUT"
echo "----------------------------------------------------------------"

require_f() { # description, pattern (fixed-string)
    if grep -qF -- "$2" "$FOUT"; then
        green "  ok   $1"
    else
        red   "  MISS $1  (expected to find: $2)"
        FAIL=1
    fi
}

require_f "fault-gate raised a fatal fault"      "*** EXCEPTION"
require_f "fault-gate planted a sentinel"        "[faulttest] sentinel present"
require_f "fault-gate wiped on the fault"        "[wipe] scrubbed"
require_f "fault-gate proved sentinel scrubbed"  "secret plaintext appears 0 times"
require_f "fault-gate halted"                    "*** halted ***"

# Fault-stack edge closed: the trap frame is saved on the dedicated exception
# stack, never pushed below the stack guard page into the heap.
require_f "fault-gate frame on exception stack"  "on exception stack = true"
require_f "fault-gate frame not in heap"         "in heap = false"

# The planted sentinel must have been present pre-fault (not 0), else the proof is
# vacuous.
if grep -qF "sentinel present 0 time" "$FOUT"; then
    red "  MISS fault-gate sentinel was not actually planted (present 0)"
    FAIL=1
else
    green "  ok   fault-gate sentinel present pre-fault"
fi

# Ordering: the wipe line and the sentinel-zero proof must both appear BEFORE the
# halt line, proving the scrub ran before the machine stopped.
fw=$(grep -n "\[wipe\] scrubbed" "$FOUT" | head -1 | cut -d: -f1)
fz=$(grep -n "appears 0 times" "$FOUT" | head -1 | cut -d: -f1)
fh=$(grep -n "\*\*\* halted" "$FOUT" | head -1 | cut -d: -f1)
if [ -n "$fw" ] && [ -n "$fz" ] && [ -n "$fh" ] && [ "$fw" -lt "$fh" ] && [ "$fz" -lt "$fh" ]; then
    green "  ok   fault-gate wiped and proved zero before halting (wipe=$fw zero=$fz halt=$fh)"
else
    red   "  MISS fault-gate did not wipe+prove before halt (wipe=$fw zero=$fz halt=$fh)"
    FAIL=1
fi
rm -f "$FOUT"

# --- TLS handshake work-budget gate ------------------------------------------
# A hostile peer that floods trivial 6-byte ChangeCipherSpec records during the
# TLS handshake must not pin the single core. This is a SEPARATE short QEMU run
# against a local server that streams an unbounded CCS flood, which the reachable
# pre-crypto ServerHello loop used to skip with a bare `continue` forever. Aurora
# must now abort the handshake with a clean record/byte-budget error PROMPTLY
# (not the 200s network timeout), and the shell must answer a normal command
# afterward. If the budget regressed, the fetch hangs and this run times out
# (rc 124), failing the gate outright.
info "[ccs-gate] separate QEMU run: a ChangeCipherSpec flood must hit the handshake budget, not hang"
python3 - "$CCS_PORT" <<'PY' >/dev/null 2>&1 &
import socket, sys, threading
port = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen(8)
ccs = bytes([20, 0x03, 0x03, 0x00, 0x01, 0x01]) * 4096  # infinite CCS flood
def handle(c):
    try:
        while True:
            c.sendall(ccs)
    except Exception:
        pass
    try:
        c.close()
    except Exception:
        pass
while True:
    try:
        c, _ = s.accept()
    except Exception:
        break
    threading.Thread(target=handle, args=(c,), daemon=True).start()
PY
CCS_PID=$!
disown "$CCS_PID" 2>/dev/null || true
wait_port "$CCS_PORT"

COUT="$(mktemp)"
{
    printf 'session start\n'
    printf 'cap net\n'
    printf 'fetch -k https://10.0.2.2:%s/x\n' "$CCS_PORT"
    printf 'compute 7 + 7\n'
    printf 'exit\n'
} | run_with_timeout 30 \
        "$QEMU" -M virt -cpu max -m 512 -nographic \
        -global virtio-mmio.force-legacy=false \
        -netdev user,id=n0 -device virtio-net-device,netdev=n0 \
        -kernel "$ELF" >"$COUT" 2>&1
CCS_RC=$?
kill "$CCS_PID" >/dev/null 2>&1
echo "----------------------------------------------------------------"
cat "$COUT"
echo "----------------------------------------------------------------"

require_c() { # description, pattern (fixed-string)
    if grep -qF -- "$2" "$COUT"; then
        green "  ok   $1"
    else
        red   "  MISS $1  (expected to find: $2)"
        FAIL=1
    fi
}

require_c "ccs-gate hit the handshake budget" "[tls] handshake exceeded record/byte budget"
require_c "ccs-gate shell alive after flood"  "-> 14"
require_c "ccs-gate clean shutdown"           "[shutdown] powering off"
# A prompt clean exit (rc 0) proves the flood no longer hangs the core: if the
# budget regressed the fetch would spin on the CCS stream and QEMU would be killed
# by the watchdog with rc 124.
if [ "$CCS_RC" -ne 0 ]; then
    red   "  MISS ccs-gate QEMU did not exit cleanly (rc=$CCS_RC; 124 means the flood hung the core)"
    FAIL=1
else
    green "  ok   ccs-gate QEMU exited 0 (flood did not hang the core)"
fi
rm -f "$COUT"

# --- Slow-dribble receive-deadline gate --------------------------------------
# A hostile TLS peer that accepts the connection, sends a record header claiming
# a body just under the 16640-byte TLS ciphertext limit, then dribbles that body
# ONE byte every ~50ms and never completes the record. The record never completes, so HandshakeBudget is
# never charged, and tls_tcp_fill reports progress on every byte, so the idle
# counter never trips. Before the fix this pinned the single core for 75s+ and
# `fetch` never returned. The total per-fetch receive deadline (absolute, not
# reset by an arriving byte) must now abort the fetch PROMPTLY with a clean error,
# and the shell must answer a normal command afterward. A regression means the
# fetch hangs and QEMU is killed by the watchdog (rc 124), failing the gate.
info "[dribble-gate] separate QEMU run: a 1-byte/50ms TLS record dribble must hit the receive deadline, not hang"
python3 - "$DRIB_PORT" <<'PY' >/dev/null 2>&1 &
import socket, sys, threading, time
port = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen(8)
# A HANDSHAKE record header claiming a valid-limit-adjacent body, then the
# body one byte every 50ms, forever. It must still be below the 16640-byte
# TLSCiphertext ceiling after the record-length guard was tightened. The record never completes, so the
# handshake record/byte budget is never charged and the per-record idle counter
# never trips (every byte looks like progress). Only an ABSOLUTE per-fetch
# deadline can stop this.
BODY = 16000
def handle(c):
    try:
        c.sendall(bytes([22, 0x03, 0x03, (BODY >> 8) & 0xff, BODY & 0xff]))
        while True:
            c.sendall(b"\x00")
            time.sleep(0.05)
    except Exception:
        pass
    try:
        c.close()
    except Exception:
        pass
while True:
    try:
        c, _ = s.accept()
    except Exception:
        break
    threading.Thread(target=handle, args=(c,), daemon=True).start()
PY
DRIB_PID=$!
disown "$DRIB_PID" 2>/dev/null || true
wait_port "$DRIB_PORT"

DOUT="$(mktemp)"
DSTART=$(date +%s)
{
    printf 'session start\n'
    printf 'cap net\n'
    printf 'fetch -k https://10.0.2.2:%s/x\n' "$DRIB_PORT"
    printf 'compute 7 + 7\n'
    printf 'exit\n'
} | run_with_timeout 45 \
        "$QEMU" -M virt -cpu max -m 512 -nographic \
        -global virtio-mmio.force-legacy=false \
        -netdev user,id=n0 -device virtio-net-device,netdev=n0 \
        -kernel "$ELF" >"$DOUT" 2>&1
DRIB_RC=$?
DEND=$(date +%s)
kill "$DRIB_PID" >/dev/null 2>&1
echo "----------------------------------------------------------------"
cat "$DOUT"
echo "----------------------------------------------------------------"
info "[dribble-gate] elapsed $((DEND-DSTART))s (a 75s+ hang would be killed at the 45s watchdog)"

require_d() { # description, pattern (fixed-string)
    if grep -qF -- "$2" "$DOUT"; then
        green "  ok   $1"
    else
        red   "  MISS $1  (expected to find: $2)"
        FAIL=1
    fi
}

require_d "dribble-gate hit the receive deadline"  "[net] receive deadline exceeded (connection too slow)"
require_d "dribble-gate shell alive after dribble" "-> 14"
require_d "dribble-gate clean shutdown"            "[shutdown] powering off"
# A prompt clean exit (rc 0) proves the dribble no longer hangs the core: a
# regression spins on the never-completing record and QEMU is killed with rc 124.
if [ "$DRIB_RC" -ne 0 ]; then
    red   "  MISS dribble-gate QEMU did not exit cleanly (rc=$DRIB_RC; 124 means the dribble hung the core)"
    FAIL=1
else
    green "  ok   dribble-gate QEMU exited 0 (dribble did not hang the core)"
fi
rm -f "$DOUT"

# --- Slow/never-answering DNS receive-deadline gate --------------------------
# The DNS/ARP/ICMP receive loops in net.rs are now bounded by the same absolute
# per-operation deadline that bounds TLS/HTTP. Prove it for DNS: an inlined local
# UDP server accepts the query but NEVER replies (a black-hole nameserver). The
# resolver's small poll caps alone would let it retransmit and spin; the absolute
# deadline (a few seconds, not reset by traffic) must abort `resolve` PROMPTLY
# with a clean error, and the shell must answer a normal command afterward. QEMU
# user-net forwards guest traffic to 10.0.2.2:PORT to the host loopback, so the
# guest reaches the server via a non-privileged port passed to `resolve`. A
# regression that ignores the deadline would spin and be killed by the watchdog.
info "[dns-gate] separate QEMU run: a never-answering nameserver must hit the receive deadline, not hang"
python3 - "$DNS_PORT" <<'PY' >/dev/null 2>&1 &
import socket, sys
port = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
# Receive every DNS query and NEVER reply: a black-hole nameserver. Only an
# ABSOLUTE per-operation deadline can stop the resolver against this.
while True:
    try:
        s.recvfrom(2048)
    except Exception:
        break
PY
DNS_PID=$!
disown "$DNS_PID" 2>/dev/null || true

NOUT="$(mktemp)"
NSTART=$(date +%s)
{
    printf 'session start\n'
    printf 'resolve blackhole.aurora.test 10.0.2.2 %s\n' "$DNS_PORT"
    printf 'cap net host 10.0.2.2:%s\n' "$DNS_PORT"
    printf 'resolve blackhole.aurora.test 10.0.2.2 %s\n' "$DNS_PORT"
    printf 'compute 7 + 7\n'
    printf 'exit\n'
} | run_with_timeout 30 \
        "$QEMU" -M virt -cpu max -m 512 -nographic \
        -global virtio-mmio.force-legacy=false \
        -netdev user,id=n0 -device virtio-net-device,netdev=n0 \
        -kernel "$ELF" >"$NOUT" 2>&1
DNS_RC=$?
NEND=$(date +%s)
kill "$DNS_PID" >/dev/null 2>&1
echo "----------------------------------------------------------------"
cat "$NOUT"
echo "----------------------------------------------------------------"
info "[dns-gate] elapsed $((NEND-NSTART))s (an unbounded resolver would be killed at the 30s watchdog)"

require_n() { # description, pattern (fixed-string)
    if grep -qF -- "$2" "$NOUT"; then
        green "  ok   $1"
    else
        red   "  MISS $1  (expected to find: $2)"
        FAIL=1
    fi
}

require_n "dns-gate scoped denial before grant" "[net] denied: no network capability for 10.0.2.2:${DNS_PORT}"
require_n "dns-gate hit the receive deadline"   "[dns] no response within deadline"
require_n "dns-gate shell alive after blackhole" "-> 14"
require_n "dns-gate clean shutdown"             "[shutdown] powering off"
# A prompt clean exit (rc 0) proves the never-answering nameserver no longer hangs
# the core: a regression spins retransmitting and QEMU is killed with rc 124.
if [ "$DNS_RC" -ne 0 ]; then
    red   "  MISS dns-gate QEMU did not exit cleanly (rc=$DNS_RC; 124 means the resolver hung the core)"
    FAIL=1
else
    green "  ok   dns-gate QEMU exited 0 (never-answering nameserver did not hang the core)"
fi
rm -f "$NOUT"

# --- Shell-history flood gate -------------------------------------------------
# The interactive shell keeps an up/down-arrow command history. It used to be an
# uncapped Vec<String>: every distinct line was pushed forever, so feeding tens
# of thousands of distinct long command lines grew the Vec (and the strings it
# held) until the 4 MiB kernel heap was exhausted and the kernel panic-halted
# (the failing alloc was the history Vec doubling to 32768 * sizeof(String)).
# History is now a bounded ring (last K lines, each length-capped), so the memory
# it holds is a small constant. This SEPARATE QEMU run floods the shell with
# 30000 distinct ~200-char lines (well past the ~16k that used to OOM), then
# proves the kernel did NOT panic/OOM/halt, the heap stayed small, and the shell
# still answers a normal command afterward. A regression OOMs and the run either
# panics or is killed by the watchdog (rc 124).
info "[history-gate] separate QEMU run: a flood of 30000 distinct long command lines must not OOM the history ring"
HOUT="$(mktemp)"
HSTART=$(date +%s)
{
    printf 'mem\n'
    # 30000 distinct ~200-char lines: a unique index prefix plus filler. Each is
    # remembered, so before the cap this grew the history Vec without bound.
    python3 -c "
import sys
for i in range(30000):
    sys.stdout.write('zzhist%08d' % i + 'q'*190 + '\n')
"
    # Prove the shell survived the flood with a no-capability command, then a
    # fresh session + a distinctive compute (2 + 2 -> 4), then read the heap again.
    printf 'echo HISTORY-FLOOD-SURVIVED-Zx9Q\n'
    printf 'session start\n'
    printf 'compute 2 + 2\n'
    printf 'mem\n'
    printf 'exit\n'
} | run_with_timeout 300 \
        "$QEMU" -M virt -cpu max -m 512 -nographic \
        -global virtio-mmio.force-legacy=false \
        -netdev user,id=n0 -device virtio-net-device,netdev=n0 \
        -kernel "$ELF" >"$HOUT" 2>&1
HIST_RC=$?
HEND=$(date +%s)
# Keep only the tail: the flood reflects 30000 "unknown command" lines, but the
# gate only cares about the post-flood markers, so trim to keep the log readable.
echo "----------------------------------------------------------------"
tail -n 40 "$HOUT"
echo "----------------------------------------------------------------"
info "[history-gate] elapsed $((HEND-HSTART))s (an unbounded history would OOM before finishing)"

require_h() { # description, pattern (fixed-string)
    if grep -qF -- "$2" "$HOUT"; then
        green "  ok   $1"
    else
        red   "  MISS $1  (expected to find: $2)"
        FAIL=1
    fi
}
refute_h() { # description, pattern (regex)
    if grep -qE "$2" "$HOUT"; then
        red   "  BAD  $1  (unexpected: $2)"
        FAIL=1
    else
        green "  ok   $1"
    fi
}

require_h "history-gate shell alive after flood" "HISTORY-FLOOD-SURVIVED-Zx9Q"
require_h "history-gate compute answers post-flood" "-> 4"
require_h "history-gate clean shutdown"           "[shutdown] powering off"
refute_h  "history-gate no panic"                 "\[panic\]"
refute_h  "history-gate no alloc-error handler"   "handle_alloc_error"
refute_h  "history-gate no alloc failure"         "memory allocation of [0-9]+ bytes failed"
refute_h  "history-gate no halt"                  "\*\*\* halted \*\*\*"
refute_h  "history-gate no CPU exception"         "\*\*\* EXCEPTION"

# Heap stays bounded: parse the LAST "heap:" line (measured after the flood) and
# assert used bytes stayed well under 2 MiB. Before the fix, history alone drove
# usage past the whole 4 MiB heap and the kernel died.
HEAP_USED=$(grep -F "heap:" "$HOUT" | tail -1 | sed -E 's/.*heap:[[:space:]]*([0-9]+) \/.*/\1/')
if [ -n "$HEAP_USED" ] && [ "$HEAP_USED" -lt 2097152 ]; then
    green "  ok   history-gate heap bounded after flood (${HEAP_USED} bytes used, < 2 MiB)"
else
    red   "  MISS history-gate heap not bounded after flood (used='${HEAP_USED}')"
    FAIL=1
fi

# A prompt clean exit (rc 0) proves the flood neither OOM-halted nor hung: a
# regression panics on the failing history allocation or is killed with rc 124.
if [ "$HIST_RC" -ne 0 ]; then
    red   "  MISS history-gate QEMU did not exit cleanly (rc=$HIST_RC; 124 means it hung, other means it died)"
    FAIL=1
else
    green "  ok   history-gate QEMU exited 0 (flood did not OOM or hang the kernel)"
fi
rm -f "$HOUT"

# Blast the bundle replay table and prove its boundaries: fill all 8 slots,
# reject a ninth distinct valid bundle, then wipe (which must clear the table)
# and accept the first bundle again.
if [ "$BUNDLE_REPLAY_OK" -eq 1 ]; then
    info "[bundle-replay-gate] separate QEMU run: fill 8 replay slots, reject the ninth, wipe, replay the first"
    ROUT="$(mktemp)"
    {
        printf 'session start\n'
        for _arg in "${BUNDLE_REPLAY_ARGS[@]}"; do printf 'bundle %s\n' "$_arg"; done
        printf 'wipe\n'
        printf 'session start\n'
        printf 'bundle %s\n' "${BUNDLE_REPLAY_ARGS[0]}"
        printf 'exit\n'
    } | run_with_timeout 120 \
        "$QEMU" -M virt -cpu max -m 512 -nographic \
        -global virtio-mmio.force-legacy=false \
        -netdev user,id=n0 -device virtio-net-device,netdev=n0 \
        -kernel "$ELF" >"$ROUT" 2>&1
    RRC=$?
    tail -20 "$ROUT"
    FULL=$(grep -cF "[bundle] rejected: replay table is full" "$ROUT" || true)
    REUSED=$(grep -cF "[bundle] rejected: this exact signed bundle was already used" "$ROUT" || true)
    ACCEPTED=$(grep -cF "[bundle] signature verified; EL0 task" "$ROUT" || true)
    if [ "$FULL" -eq 1 ] && [ "$REUSED" -eq 0 ] && [ "$ACCEPTED" -eq 9 ] && [ "$RRC" -eq 0 ]; then
        green "  ok   bundle replay boundary: 8 accept, ninth table-full, wipe clears, first accepted again"
    else
        red "  BAD  bundle replay boundary (full=$FULL reused=$REUSED accepted=$ACCEPTED rc=$RRC)"
        FAIL=1
    fi
    if grep -qF "[shutdown] powering off (exit code 0)" "$ROUT" && ! grep -qE "\[panic\]|\*\*\* EXCEPTION" "$ROUT"; then
        green "  ok   bundle replay gate clean shutdown"
    else
        red "  MISS bundle replay gate shutdown/panic check"
        FAIL=1
    fi
    rm -f "$ROUT"
else
    red "  MISS bundle replay fixture generation failed"
    FAIL=1
fi

# Dedicated virtio-console control-device gate. QEMU waits for a chardev client;
# the guest must accept two fresh HELLOs, reject the repeated nonce, and issue a
# distinct CHALLENGE for each accepted HELLO before the shell exits.
if [ "$FAIL" -eq 0 ]; then
    info "[console-gate] separate QEMU run: framed HELLO/CHALLENGE and nonce replay rejection"
    CONLOG="$(mktemp)"
    if python3 "$ROOT/scripts/console-gate.py" "$ELF" >"$CONLOG" 2>&1; then
        cat "$CONLOG"
    else
        cat "$CONLOG"
        red "  BAD  virtio-console framed control gate"
        FAIL=1
    fi
    rm -f "$CONLOG"
fi

# Forced/panic wipe must also scrub the dedicated shell stack: after a shell
# wipe, put a needle on that stack, panic, then read all QEMU RAM through QMP.
if [ "$FAIL" -eq 0 ]; then
    info "[forced-wipe-gate] separate QEMU run: panic after shell wipe must scrub the dedicated stack"
    FFLOG="$(mktemp)"
    if python3 "$ROOT/scripts/forced-wipe-stack-gate.py" "$ELF" >"$FFLOG" 2>&1; then
        cat "$FFLOG"
    else
        cat "$FFLOG"
        red "  BAD  forced-wipe dedicated stack QMP gate"
        FAIL=1
    fi
    rm -f "$FFLOG"
fi

# Four pinned workers must each be preempted, resume, exit and be reclaimed.
if [ "$FAIL" -eq 0 ]; then
    info "[smp-gate] separate QEMU run: PSCI bring-up of 3 secondary cores, IPI and TLB shootdown"
    SOUT="$(mktemp)"
    printf 'echo SMP-CONTINUE\nexit\n' | run_with_timeout 120 \
        "$QEMU" -M virt -cpu max -m 512 -smp 4 -nographic \
        -global virtio-mmio.force-legacy=false \
        -kernel "$ELF" >"$SOUT" 2>&1
    SRC=$?
    grep -F "[smp]" "$SOUT" || true
    tail -25 "$SOUT"
    if grep -qF "[smp] 4 CPUs online (mask 0xf)" "$SOUT" \
        && grep -qF "[smp] IPI acknowledged by all secondary cores" "$SOUT" \
        && grep -qF "[smp] TLB shootdown acknowledged by all secondary cores" "$SOUT"; then
        green "  ok   SMP: 4 CPUs online, IPI and TLB shootdown acknowledged"
    else
        red "  MISS SMP bring-up/IPI/TLB gate"
        FAIL=1
    fi
    if [ "$(grep -cF '[smp] scheduler entered=0xf preempted=0xf finished=0xf drained=0xf' "$SOUT")" -eq 1 ]; then
        green "  ok   SMP: one pinned task per CPU preempted, resumed and reclaimed"
    else
        red "  MISS SMP per-CPU scheduler gate"
        FAIL=1
    fi
    grep -F "[smp-el0]" "$SOUT" || true
    if [ "$(tr -d '\r' <"$SOUT" | grep -cFx '[smp-el0] ready=0xf time=0xf denied=0xf guard=0xf timer=0xf live=0xe')" -eq 1 ]; then
        green "  ok   SMP: EL0 time grants, denial, guard and timer on all four CPUs"
    else
        red "  MISS SMP EL0 cohort gate"
        FAIL=1
    fi
    if [ "$(tr -d '\r' <"$SOUT" | grep -cFx '[smp-el0] peer pages checked zero=36 cohort closed')" -eq 1 ]; then
        green "  ok   SMP: all 36 reserved peer frames cleared after retirement"
    else
        red "  MISS SMP peer wipe gate"
        FAIL=1
    fi
    if [ "$SRC" -eq 0 ] && grep -qF "[smp] secondary cores parked (stop mask 0xe)" "$SOUT" \
        && grep -qF "[amnesia] PASS:" "$SOUT" \
        && grep -qF "[shutdown] powering off (exit code 0)" "$SOUT" \
        && grep -q "^SMP-CONTINUE" "$SOUT" && ! grep -qE '\[panic\]|\*\*\* EXCEPTION' "$SOUT"; then
        green "  ok   SMP: secondaries parked, boot continues and exits cleanly"
    else
        red "  MISS SMP continuation/exit gate (rc=$SRC)"
        FAIL=1
    fi
    rm -f "$SOUT"
fi

echo
if [ "$FAIL" -eq 0 ]; then
    green "BOOT TEST PASSED"
    exit 0
else
    if [ -f "$WWW_DIR/ocsp-server.log" ]; then
        echo "--- OCSP test server log (last 30 lines) ---"
        tail -30 "$WWW_DIR/ocsp-server.log"
    fi
    if [ -f "$WWW_DIR/ocsp-build.log" ]; then
        echo "--- OCSP test server build log (last 30 lines) ---"
        tail -30 "$WWW_DIR/ocsp-build.log"
    fi
    red "BOOT TEST FAILED"
    exit 1
fi
