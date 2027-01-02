# Federation lab: two on-prem servers over TLS

This is a local two-organization federation stand. It is not a production
deployment: it uses self-signed lab certificates and a shared Docker network.

Topology:

- `a.tessera.test`: auth-a + relay-a + postgres-a;
- `b.tessera.test`: auth-b + relay-b + postgres-b;
- one Caddy reverse proxy on port 443 with two TLS virtual hosts and Docker DNS
  aliases for both names;
- both auth servers trust the lab CA through `NODE_EXTRA_CA_CERTS`.

Each organization has its own KMS key set. The server-to-server requests use
the real signed federation protocol, and each side validates the other
server's signed response.

## Start

Run from a POSIX shell/WSL checkout (the KMS files need POSIX 0600 modes):

```sh
cd deploy/federation-lab
./gen-certs.sh
./init-kms.sh
cp .env.example .env
# Replace the placeholders in .env with random values.
docker compose up -d --build
```

The lab expects `/home/tessera-lab/{a,b}/kms` by default. Change `KMS_A_DIR`
and `KMS_B_DIR` in `.env` if needed.

For host-side curl/browser access, resolve `a.tessera.test` and
`b.tessera.test` to `127.0.0.1`, or use `curl --resolve` with
`--cacert certs/ca.crt`. The containers resolve both names through Docker DNS.

## Live check

```sh
./run-live-check.sh
```

This seeds one account per organization, discovers/allows each peer through
the signed metadata exchange, resolves both addresses, verifies that a blocked
peer is rejected, and re-allows it.

Useful operator commands inside an organization container:

```sh
node --import tsx scripts/federation-peer.ts add b.tessera.test
node --import tsx scripts/federation-peer.ts rediscover b.tessera.test
node --import tsx scripts/federation-peer.ts block b.tessera.test
node --import tsx scripts/federation-peer.ts allow b.tessera.test
node --import tsx scripts/federation-resolve.ts b.tessera.test bob
```

## Key rotation drill

1. Replace only `b`'s `federation-signing.pem` in its KMS directory (keep the
   other KMS files).
2. `docker compose restart auth-b`.
3. `a` must reject the old peer key: run
   `docker compose exec -T auth-a node --import tsx scripts/federation-resolve.ts b.tessera.test bob`;
   it should fail with `federation_response_invalid`.
4. Re-discover the peer:
   `docker compose exec -T auth-a node --import tsx scripts/federation-peer.ts rediscover b.tessera.test`.
5. Retry the resolve; it should succeed.

The admin federation page shows each peer's key IDs and SHA-256 fingerprints,
last seen time, last error, and actions to re-discover, block/unblock or remove
the peer. Mutating actions require the admin session and CSRF token.

## Limits

- `a.tessera.test` and `b.tessera.test` are lab-only names; no public DNS or
  ACME certificate is involved.
- The shared Docker network is a test shortcut; production servers communicate
  over the public Internet.
- Rate limits default to 120 verified inbound requests per peer per minute
  (`FEDERATION_RATE_LIMIT_PER_MINUTE`).
- Only address resolution and signed response exchange are exercised by the
  lab script. Full end-to-end message/attachment delivery still needs a real
  device/account flow; the in-process two-server test exercises the full
  envelope/prekey path.
