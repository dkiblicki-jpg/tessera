# SMS recovery fallback evidence — 2026-12-30

Commands:

```powershell
cd server
pnpm typecheck
pnpm test

cd ..\android
.\gradlew.bat :core:testDebugUnitTest :app:testDebugUnitTest :app:assembleDebug --no-daemon --offline
```

Result:

- server: **59 tests, 11 files, 0 failures** (21 identity tests);
- Android core: **73 JVM tests, 11 files, 0 failures**;
- Android app: **19 JVM tests, 3 files, 0 failures**; debug APK assembled.

Implemented SMS fallback scope:

- A `login` flow ticket can be created only by `completePasskeyLogin`.
- `POST /v1/auth/recovery/sms/start` requires that ticket and the registered
  phone; the phone is matched against the account's stored `phone_hmac`.
- `POST /v1/auth/recovery/sms/verify` consumes the login ticket and SMS
  challenge, matches the phone again and returns a short-lived one-shot
  `recovery` ticket usable only for TOTP enroll/confirm.
- Normal login is not changed: it still requires passkey + TOTP.
- Lost passkey: `POST /v1/auth/recovery/passkey/sms/start` verifies the current
  TOTP before sending SMS; `POST /v1/auth/recovery/passkey/sms/verify` returns a
  recovery ticket for replacement passkey enrollment. No SMS-only login or
  passkey replacement is possible.
- The Android lost-TOTP and lost-passkey screens offer SMS fallback only from
  their respective recovery flows; they show a SIM-swap/recovery warning and can
  return to the recovery-code path.
- Recovery tickets now have a separate 5-minute TTL instead of the 15-minute
  flow-ticket TTL.

Tests cover:

- invalid phone rejected before sending;
- passkey login ticket required;
- SMS challenge + verification -> TOTP replacement ticket;
- lost-passkey SMS start requires TOTP and only then sends SMS; verification
  returns a recovery ticket that replaces the passkey and removes the old one;
- login ticket cannot be reused for a recovery-code path after SMS verify;
- a recovery ticket expires after 5 minutes (not the 15-minute flow-ticket TTL);
- AuthClient SMS endpoints are unauthenticated and do not send DPoP/bearer
  headers (the login ticket is the capability).

Not verified:

- real Twilio delivery / provider failure and retry behavior;
- SIM-swap resistance (SMS is the documented fallback risk, C-06/DEV-019);
- Android SMS recovery UI runtime/E2E;
- both-lost recovery still requires two recovery codes + 72h (SMS alone never
  recovers the account).
