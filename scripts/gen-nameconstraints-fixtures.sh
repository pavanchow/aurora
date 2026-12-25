#!/usr/bin/env bash
# Regenerate the nameConstraints test PKI in logic/testdata (requires openssl).
set -euo pipefail
OUT="${1:?usage: gen-nameconstraints-fixtures.sh <output-dir>}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
cd "$TMP"
openssl ecparam -name prime256v1 -genkey -noout -out root.key
openssl req -x509 -new -key root.key -sha256 -days 36500 \
  -subj '/CN=Aurora NameConstraints Root CA' \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' -out root.crt 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out int.key
openssl req -new -key int.key -subj '/CN=Aurora NameConstraints CA' -out int.csr 2>/dev/null
printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nnameConstraints=critical,permitted;DNS:example.com,excluded;DNS:bad.example.com,permitted;IP:10.0.2.0/255.255.255.0\n' > int.ext
openssl x509 -req -in int.csr -CA root.crt -CAkey root.key -CAcreateserial \
  -days 36500 -sha256 -extfile int.ext -out int.crt 2>/dev/null
for spec in 'good:DNS:www.example.com,IP:10.0.2.2' 'exact:DNS:example.com,IP:10.0.2.2' \
            'badprefix:DNS:badexample.com,IP:10.0.2.2' 'excluded:DNS:bad.example.com,IP:10.0.2.2' \
            'badip:DNS:www.example.com,IP:10.0.3.2'; do
  name=${spec%%:*}; san=${spec#*:}
  openssl ecparam -name prime256v1 -genkey -noout -out "$name.key"
  openssl req -new -key "$name.key" -subj "/CN=$name.aurora.test" -out "$name.csr" 2>/dev/null
  printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=%s\n' "$san" > "$name.ext"
  openssl x509 -req -in "$name.csr" -CA int.crt -CAkey int.key -CAcreateserial \
    -days 36500 -sha256 -extfile "$name.ext" -out "$name.crt" 2>/dev/null
done
mkdir -p "$OUT"
for name in root int good exact badprefix excluded badip; do
  openssl x509 -in "$name.crt" -outform DER -out "$OUT/nc-$name.der"
done
echo "wrote nameConstraints fixtures to $OUT"
