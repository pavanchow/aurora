#!/usr/bin/env bash
# Generate DER fixtures for the negative X.509 policy tests. Uses the committed
# Aurora test root key; all leaf/intermediate private keys live only in a temp dir.
set -eu

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/logic/testdata"
ROOT_KEY="$ROOT/scripts/tls-testchain/root.key"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
DAYS=36500
genkey() { openssl ecparam -name prime256v1 -genkey -noout -out "$1" 2>/dev/null; }
sign_csr() { # csr ca cert key ext out
  openssl x509 -req -in "$1" -CA "$2" -CAkey "$3" -CAcreateserial -days "$DAYS" -sha256 \
      -extfile "$4" -out "$5" 2>/dev/null
}
der() { openssl x509 -in "$1" -outform DER -out "$2"; }

# One ordinary intermediate that signs the leaf-level negative cases. A
# temporary self-signed copy of the committed test root makes the openssl
# command line uniform. Its key is exactly scripts/tls-testchain/root.key.
genkey "$TMP/int.key"
openssl req -new -key "$TMP/int.key" -subj "/CN=Aurora Negative Test CA" -out "$TMP/int.csr" 2>/dev/null
printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' > "$TMP/int.ext"
openssl req -x509 -new -key "$ROOT_KEY" -sha256 -days "$DAYS" -subj "/CN=Aurora Test Root CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$TMP/root.crt" 2>/dev/null
sign_csr "$TMP/int.csr" "$TMP/root.crt" "$ROOT_KEY" "$TMP/int.ext" "$TMP/int.crt"
der "$TMP/int.crt" "$OUT/neg_int.der"

leaf() { # name ext
  local n="$1" ext="$2"
  genkey "$TMP/$n.key"
  openssl req -new -key "$TMP/$n.key" -subj "/CN=neg.aurora.test" -out "$TMP/$n.csr" 2>/dev/null
  printf '%s\n' "$ext" > "$TMP/$n.ext"
  sign_csr "$TMP/$n.csr" "$TMP/int.crt" "$TMP/int.key" "$TMP/$n.ext" "$TMP/$n.crt"
  der "$TMP/$n.crt" "$OUT/$n.der"
}

GOOD='basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:neg.aurora.test'
leaf neg_good "$GOOD"
leaf neg_noeku 'basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
subjectAltName=DNS:neg.aurora.test'
leaf neg_noku 'basicConstraints=CA:FALSE
extendedKeyUsage=serverAuth
subjectAltName=DNS:neg.aurora.test'
leaf neg_clienteku 'basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectAltName=DNS:neg.aurora.test'
leaf neg_leafca 'basicConstraints=critical,CA:TRUE
keyUsage=critical,digitalSignature,keyCertSign
extendedKeyUsage=serverAuth
subjectAltName=DNS:neg.aurora.test'
leaf neg_badcrit 'basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:neg.aurora.test
1.2.3.4.5=critical,ASN1:UTF8String:unknown-critical'
leaf neg_nosans 'basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth'

# CA with basicConstraints present but not critical.
genkey "$TMP/noncrit.key"
openssl req -new -key "$TMP/noncrit.key" -subj "/CN=Aurora Noncritical CA" -out "$TMP/noncrit.csr" 2>/dev/null
printf 'basicConstraints=CA:TRUE\nkeyUsage=critical,keyCertSign\n' > "$TMP/noncrit.ext"
sign_csr "$TMP/noncrit.csr" "$TMP/root.crt" "$ROOT_KEY" "$TMP/noncrit.ext" "$TMP/noncrit.crt"
der "$TMP/noncrit.crt" "$OUT/neg_noncrit_ca.der"
genkey "$TMP/noncrit_leaf.key"; openssl req -new -key "$TMP/noncrit_leaf.key" -subj "/CN=neg.aurora.test" -out "$TMP/noncrit_leaf.csr" 2>/dev/null
printf '%s\n' "$GOOD" > "$TMP/noncrit_leaf.ext"
sign_csr "$TMP/noncrit_leaf.csr" "$TMP/noncrit.crt" "$TMP/noncrit.key" "$TMP/noncrit_leaf.ext" "$TMP/noncrit_leaf.crt"
der "$TMP/noncrit_leaf.crt" "$OUT/neg_noncrit_leaf.der"

# CA without keyCertSign.
genkey "$TMP/nokeysign.key"
openssl req -new -key "$TMP/nokeysign.key" -subj "/CN=Aurora NoKeySign CA" -out "$TMP/nokeysign.csr" 2>/dev/null
printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature,cRLSign\n' > "$TMP/nokeysign.ext"
sign_csr "$TMP/nokeysign.csr" "$TMP/root.crt" "$ROOT_KEY" "$TMP/nokeysign.ext" "$TMP/nokeysign.crt"
der "$TMP/nokeysign.crt" "$OUT/neg_nokeysign_ca.der"
genkey "$TMP/nokeysign_leaf.key"; openssl req -new -key "$TMP/nokeysign_leaf.key" -subj "/CN=neg.aurora.test" -out "$TMP/nokeysign_leaf.csr" 2>/dev/null
printf '%s\n' "$GOOD" > "$TMP/nokeysign_leaf.ext"
sign_csr "$TMP/nokeysign_leaf.csr" "$TMP/nokeysign.crt" "$TMP/nokeysign.key" "$TMP/nokeysign_leaf.ext" "$TMP/nokeysign_leaf.crt"
der "$TMP/nokeysign_leaf.crt" "$OUT/neg_nokeysign_leaf.der"

# pathLenConstraint 0: signing a leaf is allowed, an extra CA below is not.
genkey "$TMP/pl0.key"
openssl req -new -key "$TMP/pl0.key" -subj "/CN=Aurora PathLen0 CA" -out "$TMP/pl0.csr" 2>/dev/null
printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n' > "$TMP/pl0.ext"
sign_csr "$TMP/pl0.csr" "$TMP/root.crt" "$ROOT_KEY" "$TMP/pl0.ext" "$TMP/pl0.crt"
der "$TMP/pl0.crt" "$OUT/neg_pl0_ca.der"
genkey "$TMP/pl0_leaf.key"; openssl req -new -key "$TMP/pl0_leaf.key" -subj "/CN=neg.aurora.test" -out "$TMP/pl0_leaf.csr" 2>/dev/null
printf '%s\n' "$GOOD" > "$TMP/pl0_leaf.ext"
sign_csr "$TMP/pl0_leaf.csr" "$TMP/pl0.crt" "$TMP/pl0.key" "$TMP/pl0_leaf.ext" "$TMP/pl0_leaf.crt"
der "$TMP/pl0_leaf.crt" "$OUT/neg_pl0_leaf.der"
genkey "$TMP/pl0sub.key"; openssl req -new -key "$TMP/pl0sub.key" -subj "/CN=Aurora PathLen0 Sub CA" -out "$TMP/pl0sub.csr" 2>/dev/null
printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n' > "$TMP/pl0sub.ext"
sign_csr "$TMP/pl0sub.csr" "$TMP/pl0.crt" "$TMP/pl0.key" "$TMP/pl0sub.ext" "$TMP/pl0sub.crt"
der "$TMP/pl0sub.crt" "$OUT/neg_pl0_sub.der"
genkey "$TMP/pl0sub_leaf.key"; openssl req -new -key "$TMP/pl0sub_leaf.key" -subj "/CN=neg.aurora.test" -out "$TMP/pl0sub_leaf.csr" 2>/dev/null
printf '%s\n' "$GOOD" > "$TMP/pl0sub_leaf.ext"
sign_csr "$TMP/pl0sub_leaf.csr" "$TMP/pl0sub.crt" "$TMP/pl0sub.key" "$TMP/pl0sub_leaf.ext" "$TMP/pl0sub_leaf.crt"
der "$TMP/pl0sub_leaf.crt" "$OUT/neg_pl0_sub_leaf.der"

echo "negative X.509 fixtures regenerated in $OUT"
