# Peer-signed federation responses — 2027-01-01

Implemented response authentication for federation v1:

- inbound federation routes sign successful response bodies with the responder's
  federation key;
- response JWT:
  - `typ: federation-response+jwt`;
  - issuer = responder domain;
  - audience `tessera-federation-response`;
  - unique JTI;
  - `request_jti` binding to the verified request;
  - path and SHA-256 body hash;
  - 60s lifetime;
- response header: `x-tessera-federation-response`;
- outbound resolve/prekeys/identity/envelope clients require and verify the
  response header, issuer, audience, request JTI, path, body hash and expiry.

Validation:

- server suite: **101 passed, 2 skipped (103)**; typecheck passes;
- two-server integration test now passes with B signing and A verifying the
  response;
- test mocks in federation tests sign responses with peer keys.

Still open:

- Hosted AWS entrypoint still uses auth signing key for federation.
- No live networked TLS two-server test.
- Android Key Attestation.
- Receipts forwarding and remote safety UX.
