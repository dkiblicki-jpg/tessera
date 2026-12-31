# Security policy

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability. Send a private report
to the security contact published on the production domain (PGP key and
security.txt must be available before GA). Include:

- affected component/version;
- reproduction steps or proof of concept;
- impact assessment;
- whether any real user data was accessed.

Do not test against production accounts you do not own. Do not upload real
message content. We will acknowledge critical reports within 24 hours and
other reports within 72 hours.

Before any production launch, this section must be replaced with the real
contact, PGP fingerprint, disclosure policy, safe-harbor terms and bug-bounty
scope. The placeholder is intentionally not a live contact.

## Scope and guarantees

- The server must never receive plaintext messages, message keys, identity
  private keys, contact books or raw phone contact lists.
- Envelopes are transport data: TTL <= 7 days, deleted after ack/expiry, not
  backed up, not content-indexed.
- The local history is limited to 7 days and is stored in an encrypted local
  database.
- No key escrow and no server-side decryption capability.

Reports that demonstrate a violation of any of these invariants are treated as
P0, even if no user is affected yet.

## Out of scope

- Attacks requiring a fully compromised/unlocked device, unless they break a
  stated guarantee beyond the documented threat model.
- Social engineering of users that does not bypass a technical control.
- Denial-of-service without a security impact beyond availability (still
  welcome as reliability reports).
- Missing features explicitly listed as out of scope in README/docs
  (groups, contact import, encrypted backup).

## Disclosure and safe harbor

We support coordinated disclosure. Do not publish details before a fix and a
mutually agreed disclosure date. Legal terms, safe harbor and any bounty
program must be approved by counsel before GA.
