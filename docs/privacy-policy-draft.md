# Tessera privacy policy — DRAFT

> **DRAFT — NOT LEGAL ADVICE, NOT PUBLISHED, NOT APPROVED.**
> Placeholders in brackets must be filled by the legal entity and reviewed by
> counsel for every target jurisdiction before any beta or store distribution.
> The technical descriptions below come from the architecture, PIA, retention
> policy and runtime configuration; they must be re-checked against the final
> deployment before publication.

Last updated: [DATE]

## 1. Who we are

[LEGAL ENTITY], [REGISTERED ADDRESS], is the controller for the Tessera
service (`[SERVICE NAME]`). Privacy contact: [PRIVACY EMAIL]. Data protection
contact: [DPO / REPRESENTATIVE, if required].

This policy applies to the Tessera Android app, iOS app, and the servers that
provide accounts, message relay and push wake-up. It does not apply to
third-party services you contact through your device.

## 2. What Tessera does

Tessera is an end-to-end encrypted messenger. Message and attachment contents
are encrypted on your devices. The relay stores only opaque ciphertext
envelopes, for at most seven days, and deletes them on acknowledgement or
expiry. It does not keep a message history and does not enable backups or
point-in-time recovery for envelopes.

The server still processes account and connection metadata described below.
**Tessera is not an anonymity service.** It can see that a routing ID received
an envelope, when, its size and the source network address, even though it
cannot read the message.

## 3. Data we process

### 3.1 Account and authentication data

- Phone number (required for registration, SMS verification and recovery).
- Random account ID and opaque routing ID.
- Passkey credential IDs and public keys; TOTP secret (encrypted at rest);
  recovery-code hashes (Argon2id); DPoP public keys.
- Authentication events and audit records (for example device approval, revoke,
  step-up, recovery request, account deletion).
- Recovery requests and their metadata; recovery codes are verified in memory
  and are not retained in plaintext.

Private keys, TOTP secrets and recovery codes are never sent to the server in
plaintext except the transient protocol messages required for enrollment,
verification or recovery. The server cannot recover your messages.

### 3.2 Devices and push

- Device platform, registration ID, public identity/prekeys, routing IDs,
  device name (encrypted at rest), status, timestamps and push token
  (encrypted at rest).
- Push payloads are generic: they do not contain message text, sender identity
  or attachment content. The push provider can still see the fact of a wake-up,
  its timing and the device token.
- Device names and passkey labels are account metadata. They are encrypted at
  rest but are visible to your signed-in devices; they are not end-to-end
  encrypted content.

### 3.3 Messages and attachments

- Message and attachment content is end-to-end encrypted on your device.
- The relay stores opaque envelopes (ciphertext, size, recipient routing ID,
  timestamps, TTL) for at most seven days. It deletes them on acknowledgement
  or expiry and does not keep a message table, backup or PITR copy.
- The recipient and sender devices keep local history for no longer than seven
  days; you can delete it earlier. Local history is encrypted with SQLCipher.
- The server cannot decrypt content and cannot restore deleted local history.
  If all your devices are lost and you have no backup of your local data, the
  history cannot be recovered.

### 3.4 Connection and operational metadata

We process network and operational metadata needed to deliver traffic and
protect the service: IP address, connection/TLS metadata, time, envelope size,
routing IDs, delivery/acknowledgement events and rate-limit signals. We do not
use this data for advertising or profiling. Operational logs are designed not
to contain message content or private keys; where retained, they are limited in
time and access. Final retention periods and regions must be completed by
[SECURITY/LEGAL] before publication.

### 3.5 Recovery and SMS

Recovery codes, TOTP and SMS are used only for account recovery. The SMS
provider receives the phone number and message needed to deliver a one-time
code or a recovery warning. A recovery request is delayed and can be cancelled
from a trusted active device. The server sees recovery codes transiently
during offline verification; it stores only hashes.

### 3.6 Contacts and diagnostics

- We do not upload your address book, contact names, phone contacts or social
  graph. Contact discovery is disabled in the beta scope; pairing uses an
  opaque routing ID or QR code.
- The current client builds do not include third-party advertising or analytics
  SDKs. Any future opt-in diagnostics must be disclosed and consented to
  separately; message content must not be included.

## 4. Why we use data and legal bases

| Purpose | Data | Legal basis (to confirm by jurisdiction) |
|---|---|---|
| Create and operate your account | phone, account ID, passkeys, TOTP, recovery hashes, devices | contract |
| Deliver messages | opaque envelopes, routing IDs, timestamps, size | contract |
| Secure the account and service | auth/audit, device metadata, attestation results, rate limits, IP | legitimate interests / legal obligations |
| Recover access | recovery request, phone, codes, SMS, trusted-device approval | contract / legitimate interests |
| Push wake-up | push token, generic wake payload | contract |
| Legal compliance and security incidents | audit and security records | legal obligations / legitimate interests |

Where consent is the required basis, you can withdraw it without affecting
earlier processing. Some processing is necessary to provide the service; if
you refuse it, you may not be able to use Tessera.

## 5. Sharing and subprocessors

If you use the in-app **Report abuse** action, it opens your own email client
with the contact routing ID and app version; no message content is attached
automatically. We receive only the e-mail you choose to send.

We do not sell personal data and do not share it for advertising. We use
service providers for cloud hosting, databases, KMS/HSM, SMS and push delivery,
and app distribution. They receive only the data needed for their function:
for example, the SMS provider receives the phone number; the push provider
receives a device token and a generic wake; the cloud/KMS provider processes
encrypted account metadata and operational data.

Current subprocessors, regions and contracts: [TO BE COMPLETED BEFORE BETA].
We may disclose data if required by law, to protect rights and safety, or in a
merger/reorganisation subject to appropriate safeguards. We do not disclose
message content because we do not have it.

## 6. Retention

| Data | Retention |
|---|---|
| Opaque envelopes | ≤7 days, or immediately on acknowledgement |
| Local message/attachment history | ≤7 days on the device; earlier on user deletion |
| Account/device/passkey/TOTP/recovery data | while the account is active; deleted on account deletion |
| Push tokens | until the device is revoked, signed out, or the account is deleted |
| Recovery requests | [CONFIRM WINDOW], then deleted/expired |
| Attestation replay hash | 10 minutes |
| Auth/security audit records | [CONFIRM POLICY; design target 365 days] |
| Connection/operational logs | [CONFIRM POLICY; design target ≤14 days] |
| Support requests | [CONFIRM POLICY] |

Backups/PITR for message envelopes are intentionally disabled. Account-plane
backup/DR policy, if enabled, must be documented and disclosed before
publication.

## 7. Your rights

Depending on your jurisdiction, you may have rights to access, correct, delete,
restrict or object to processing, and to data portability. You can:

- delete your account in the app; this removes account/device/key metadata and
  queues relay deletion of pending envelopes;
- manage devices, revoke sessions, rotate recovery codes, reset TOTP, clear
  local history and block contacts;
- contact [PRIVACY EMAIL] to exercise other rights or complain to your data
  protection authority.

The server cannot provide your message history because it does not store it.
Deletion of local history is device-local; we cannot delete data from a device
we do not control except through the app's own controls.

## 8. Security

We use TLS 1.3 with certificate pinning in the clients, DPoP-bound access
tokens, mandatory passkey + TOTP, step-up for sensitive actions, encrypted
account metadata, hardware-backed keystores, encrypted local storage with
retention rules, and attestation checks at registration/login. These measures
reduce risk but cannot eliminate it: a compromised device, a malicious
provider, traffic analysis, metadata correlation or a legal order can still
affect you. No independent security audit of this pre-production system has
been completed yet.

## 9. International transfers

Data may be processed in [REGIONS] by the providers listed above. Where
required, transfers rely on [SCCs / adequacy decision / other mechanism].
The final list must be completed before beta.

## 10. Children

Tessera is intended for users aged 18 or older. We do not knowingly collect
data from children. If you believe a child has used the service, contact us.

## 11. Changes

We may update this policy. Material changes will be communicated in the app or
at [URL] before they take effect. The version and date will be recorded.

## 12. Contact

[LEGAL ENTITY], [ADDRESS]
Privacy: [PRIVACY EMAIL]
Security: [SECURITY EMAIL]
DPO/representative: [CONTACT]

## 13. Pre-publication checklist

- [ ] Legal entity, address, contacts, DPO/representative and region list filled.
- [ ] Retention periods confirmed against deployed configuration.
- [ ] Subprocessor list and DPAs completed.
- [ ] Age policy and store ratings confirmed.
- [ ] Privacy policy URL, support URL and Data Safety/App Privacy labels
      published and linked in both stores.
- [ ] Legal review for all launch jurisdictions.
- [ ] The service is not described as anonymous or as guaranteeing
      non-disclosure against legal process.
