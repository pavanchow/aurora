# Optional stapled OCSP policy

`fetch --require-ocsp https://host/path` turns on an explicit TLS policy. Without
the flag, Aurora behaves as before: no revocation check. With the flag, the TLS
13 Certificate message must contain a valid leaf `status_request` extension and
the connection is rejected if the staple is missing or invalid.

## What is checked

- The leaf CertificateEntry `status_request` extension has status type `ocsp`
  and an exact 3-byte OCSPResponse length.
- The OCSPResponse has responseStatus `successful` and contains BasicOCSPResponse.
- The BasicOCSPResponse signature verifies over the exact tbsResponseData bytes
  with the presented issuer certificate (the next certificate in the chain).
- The matching SingleResponse CertID uses SHA-256; issuerNameHash is
  SHA-256(issuer subject DER), issuerKeyHash is SHA-256(issuer spki key bits),
  and the serial matches the presented leaf.
- CertStatus is `good`; `revoked` and `unknown` are rejected.
- `thisUpdate <= now <= nextUpdate`, nextUpdate is required, and producedAt is
  not in the future.
- Missing, malformed, over-long, wrong-signer or wrong-CertID responses reject
  with a distinct TLS certificate-rejected reason.

The flag requires HTTPS and cannot be combined with `-k`. Redirects keep it on.

## Deliberate limits

- No online OCSP or CRL fetch; that would leak the visited hostname. Only a
  server-provided staple is checked.
- No OCSP request nonce. The issuer signature, CertID and thisUpdate/nextUpdate
  are checked, but the response is not fresh for this exact handshake.
- Only an issuer-signed response whose issuer certificate is in the presented
  chain is accepted. Delegated `id-kp-OCSPSigning` responders are not accepted.
- SHA-256 CertIDs are required; SHA-1 responses are rejected as unsupported.
- A server that does not staple gets a normal connection unless the caller uses
  `--require-ocsp`; revocation is not checked in the default mode.

## Verification

The OCSP parser has host tests for good, revoked, wrong-signature, wrong-serial,
not-yet-valid, stale and truncated responses. The QEMU gate generates a
SHA-256 issuer-signed response for the test leaf, serves it from a small Go TLS
1.3 server (`scripts/ocsp-test-server.go`, using Certificate.OCSPStaple), requires
`--require-ocsp` to accept it, and requires the same flag to reject an OpenSSL
server that sends no staple. OpenSSL's `s_server` uses SHA-1 CertIDs for its
`-status_file` matcher, which is why the positive fixture uses the Go server.
