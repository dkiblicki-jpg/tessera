# Android pending recovery cancel UI — 2026-12-31

Adds the missing Android trusted-device view of pending 72h recovery requests
and the ability to cancel them. iOS already had the pending request list and
cancel action; Android had the API methods but no UI or home refresh.

## Changes

- `HomeUiState.recoveryRequests` loads from `GET /v1/auth/recovery/requests`.
- `refreshDevices` now fetches devices, passkeys and pending recovery requests
  together.
- `AuthViewModel.cancelRecovery(requestId)` calls
  `POST /v1/auth/recovery/cancel`, refreshes the list, and reports
  "Recovery request cancelled."
- Account screen shows **Pending recovery requests** with requested time,
  claim-allowed time and a **Cancel recovery** confirmation dialog.
- The server requires an active trusted device; no step-up is used for this
  cancellation path (existing server behavior).
- Tests:
  - `cancelsPendingRecoveryRequest`;
  - fake gateway now stores/cancels pending requests.
- `:app` **36 tests, 6 files, 0 failures**; `assembleDebug` — BUILD SUCCESSFUL.

## Limitation

- The UI is not covered by the Compose UI instrumentation test.
- Push/wake can be delayed; the request is visible on the next home refresh.
- SMS warning + trusted-device cancel still depend on provider delivery and a
  trusted device being available (DEV-019).
- iOS remains uncompiled.
