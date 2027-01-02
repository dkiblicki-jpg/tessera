#!/bin/sh
set -eu
cd "$(dirname "$0")"
mkdir -p certs
if [ -e certs/ca.key ] || [ -e certs/a.key ] || [ -e certs/b.key ]; then
  echo "refusing to overwrite existing lab certificates" >&2
  exit 1
fi

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out certs/ca.key
openssl req -x509 -new -key certs/ca.key -sha256 -days 30 \
  -subj "/CN=Tessera Federation Lab CA" -out certs/ca.crt

for name in a b; do
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "certs/$name.key"
  openssl req -new -key "certs/$name.key" -subj "/CN=$name.tessera.test" -out "certs/$name.csr"
  printf 'subjectAltName=DNS:%s.tessera.test\nextendedKeyUsage=serverAuth\n' "$name" > "certs/$name.ext"
  openssl x509 -req -in "certs/$name.csr" -CA certs/ca.crt -CAkey certs/ca.key \
    -CAcreateserial -days 30 -sha256 -extfile "certs/$name.ext" -out "certs/$name.crt"
  rm -f "certs/$name.csr" "certs/$name.ext"
done
chmod 600 certs/*.key
printf 'lab CA and server certificates written to certs/\n'
