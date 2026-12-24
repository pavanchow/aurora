#!/usr/bin/env bash
# Generate the RSA PKCS#1 v1.5 certificate-chain fixtures used by host tests.
# Output: rsaroot.der, rsaint.der, rsaleaf.der in logic/testdata. The host tests
# derive the trust anchor from rsaroot.der rather than pinning duplicated bytes.
set -eu
OUT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/logic/testdata"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
openssl genrsa -out "$TMP/root.key" 2048 2>/dev/null
openssl req -x509 -new -key "$TMP/root.key" -sha256 -days 36500 -subj "/CN=Aurora RSA Test Root CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$TMP/root.crt" 2>/dev/null
openssl genrsa -out "$TMP/int.key" 2048 2>/dev/null
openssl req -new -key "$TMP/int.key" -subj "/CN=Aurora RSA Test Intermediate CA" -out "$TMP/int.csr" 2>/dev/null
printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' > "$TMP/int.ext"
openssl x509 -req -in "$TMP/int.csr" -CA "$TMP/root.crt" -CAkey "$TMP/root.key" -CAcreateserial \
  -days 36500 -sha256 -extfile "$TMP/int.ext" -out "$TMP/int.crt" 2>/dev/null
openssl genrsa -out "$TMP/leaf.key" 2048 2>/dev/null
openssl req -new -key "$TMP/leaf.key" -subj "/CN=rsa.aurora.test" -out "$TMP/leaf.csr" 2>/dev/null
printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:rsa.aurora.test\n' > "$TMP/leaf.ext"
openssl x509 -req -in "$TMP/leaf.csr" -CA "$TMP/int.crt" -CAkey "$TMP/int.key" -CAcreateserial \
  -days 36500 -sha256 -extfile "$TMP/leaf.ext" -out "$TMP/leaf.crt" 2>/dev/null
for n in root int leaf; do openssl x509 -in "$TMP/$n.crt" -outform DER -out "$OUT/rsa$n.der"; done
echo "RSA chain fixtures regenerated in $OUT"
