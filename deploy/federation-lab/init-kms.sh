#!/bin/sh
set -eu

# Creates two independent local-KMS key sets for the lab. The files must live
# on a POSIX filesystem because loadLocalKmsFromFiles rejects group/other
# readable keys and NTFS mounts do not preserve those modes.
for org in a b; do
  dir=${1:-/home/tessera-lab}/$org/kms
  if [ -e "$dir/master.key" ] || [ -e "$dir/jwt-signing.pem" ] || [ -e "$dir/federation-signing.pem" ]; then
    echo "refusing to overwrite existing KMS files in $dir" >&2
    exit 1
  fi
  mkdir -p "$dir"
  openssl rand -out "$dir/master.key" 32
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/jwt-signing.pem"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/federation-signing.pem"
  chown 1000:1000 "$dir" "$dir/master.key" "$dir/jwt-signing.pem" "$dir/federation-signing.pem"
  chmod 700 "$dir"
  chmod 600 "$dir/master.key" "$dir/jwt-signing.pem" "$dir/federation-signing.pem"
done
printf 'lab KMS keys written under %s\n' "${1:-/home/tessera-lab}"
