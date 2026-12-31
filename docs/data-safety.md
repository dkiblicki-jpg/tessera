# Store privacy-label mapping — DRAFT

> **DRAFT — NOT LEGAL ADVICE.** This is an internal mapping from the system
> design to Google Play Data Safety and Apple App Privacy vocabulary. The
> store declarations must be completed by the legal/product owner against the
> final deployment; the classifications below are not a submission.

## 1. Google Play Data Safety

Data types expected to be declared:

| Category | Data | Collected? | Shared? | Purpose | Notes |
|---|---|---|---|---|---|
| Personal info | Phone number | Yes | Service provider only | Account management, security, recovery | Required; SMS provider processes it |
| Messages | In-app messages | Yes (opaque ciphertext) | Service provider only | App functionality | E2E; relay cannot read; ≤7 days; no history/backup |
| Photos/videos, files/docs | User-selected attachments | Yes (opaque ciphertext) | Service provider only | App functionality | E2E; ≤7 days; local Save by user |
| Device or other IDs | Push token, device/account IDs, DPoP/public keys | Yes | Service provider only | App functionality, security | Push provider sees token/wake; no ad ID |
| App activity | Auth/security events | Yes | No | Security, fraud prevention | Audit; no content |
| Contacts | Address book/contact names | No | — | — | Contact discovery off; local only |
| Location | — | No | — | — | No location permission |
| Financial info | — | No | — | — | No payments |
| Health/fitness | — | No | — | — | No health data |
| Browsing/web history | — | No | — | — | No web content |
| App diagnostics/crash | — | Not currently | — | — | No third-party crash/analytics SDK in current build; add only with disclosure/consent |
| Advertising ID | — | No | — | — | No advertising SDK |

Security practices to declare:

- data encrypted in transit (TLS 1.3; message content additionally E2E);
- users can request deletion (in-app account deletion and support contact);
- no independent security review yet;
- data used for app functionality and security only; no advertising;
- no sale of personal data.

Open questions for legal/product:

1. Whether opaque relay ciphertext counts as "collected" under the current Play
   definition; the conservative answer is yes.
2. Whether service providers count as "shared" (normally no, but confirm with
   current Play guidance).
3. Final retention for operational/audit logs.
4. The final crash/diagnostics position (none today; if added, declare it).

## 2. Apple App Privacy

Expected "Data Linked to You" categories:

- **Contact Info**: phone number — App Functionality, Account Management,
  Security.
- **User Content**: messages and user-selected photos/files — App Functionality;
  end-to-end encrypted and not accessible to the developer.
- **Identifiers**: device/account IDs, push token — App Functionality, Security.
- **Other Data**: device metadata (name, platform, status) — App Functionality,
  Security.

Expected "Data Not Collected":

- contacts/address book, precise location, health, financial, browsing history,
  advertising data.

Privacy practices:

- Data is not used for tracking.
- No third-party advertising/analytics SDK in current build.
- Data is encrypted in transit; message content is end-to-end encrypted.
- Users can delete the account in the app; local history can be cleared.
- Independent security review not yet complete.

Open questions:

1. Whether E2E-encrypted user content must be declared as "collected" when the
   developer cannot read it. Treat it as collected until legal review says
   otherwise.
2. Final subprocessor list and international-transfer language.
3. Final support/privacy URLs and age rating.

## 3. Common store metadata required before beta

- Privacy policy URL: [URL]
- Support URL: [URL]
- Account deletion URL/instructions: in-app + [URL]
- Data Safety form: draft mapping above
- App Privacy answers: draft mapping above
- Age rating: 18+ [confirm by store/region]
- Encryption/export compliance: standard encryption declaration; message
  content E2E; legal review required
- Permission rationale: camera (QR scan), notifications (generic push),
  photos/files (user attachment selection); no contacts/location
- Content rating/UGC treatment: block is implemented and a support-email report
  link is available; server-side report intake and moderation remain absent
  (`DEV-010`), so store submission still needs a product/legal decision.

## 4. Known gaps that must not be hidden in the labels

- Metadata is visible to the server/provider; Tessera is not anonymous.
- No message history on the server; no recovery of lost local history.
- Push is generic but the provider sees a wake-up event.
- Recovery warnings depend on SMS and trusted-device UI; an additional channel
  is not implemented (`DEV-019`).
- No server-side content moderation and no structured report intake; only a
  support-email report link exists (`DEV-010`).
