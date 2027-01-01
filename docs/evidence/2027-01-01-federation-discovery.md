# Federation discovery and allowlist slice — 2027-01-01

Added federation v1 discovery/allowlist foundation:

- `010_federation_peers.sql`:
  - per-organization peer table with domain, endpoint, discovered server keys,
    allow state and timestamps.
- `server/src/federation/service.ts`:
  - HTTPS well-known discovery at
    `https://<domain>/.well-known/tessera-federation.json`;
  - validates version `tessera-federation/1`, domain match, HTTPS endpoint on
    the same host, P-256 public keys, no private `d` component;
  - allow/add/list/remove peer; redirects rejected; bounded response/timeout.
- `/.well-known/tessera-federation.json`:
  - served by auth with organization domain, endpoint and current JWKS.
- Admin UI `/admin/federation`:
  - discover/allow a peer, list allowed/discovered peers, remove.
- Federation tests cover discovery, allowlisting, removal, invalid domain and
  mismatched metadata; HTTP route test covers the well-known document.

Validation:

- server suite: **87 passed, 2 skipped (89)**; typecheck passes.

Still open (important):

- No address-resolution API between servers yet.
- No server-to-server signed request authentication yet; discovery is not
  trust for future message exchange.
- No remote prekey/device lookup, envelope forwarding or receipts.
- No open federation; admin allowlist only.
- Admin federation page was typechecked but not exercised on a live HTTPS peer.
- No Android remote-contact UI or cross-org messaging yet.
