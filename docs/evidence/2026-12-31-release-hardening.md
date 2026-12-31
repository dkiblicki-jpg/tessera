# Release-build and SBOM verification — 2026-12-31

Re-ran the production build paths after the passkey management/labels work.

## Server

```text
server> pnpm build
> tsc -p tsconfig.json
```

Result: `BUILD SUCCESSFUL`; compiled output emitted to `server/dist`
(`app.js`, `auth-main.js`, `identity/`, `push/`).

## Android release

```text
android> .\gradlew.bat :core:assembleRelease :app:bundleRelease :app:assembleRelease --no-daemon --stacktrace
```

Result: `BUILD SUCCESSFUL in 2m 55s`.

- `:core:assembleRelease` → `core-release.aar`.
- `:app:bundleRelease` → `app-release.aab` **173.4 MB**.
- `:app:assembleRelease` → `app-release-unsigned.apk` **629.5 MB**.
- R8 (`minifyReleaseWithR8`), `lintVitalRelease`, L8 desugaring and resource
  optimization completed.
- `jarsigner -verify` reports both AAB and APK as **unsigned** in this
  environment: no `TESSERA_RELEASE_*` signing material is configured. This is
  expected pre-production state, not a signed store artifact.

## Android SBOM

```text
android> .\gradlew.bat :app:androidSbom --no-daemon
```

Result: CycloneDX 1.5 JSON, `com.tessera.app`, **169 components**,
`android/app/build/reports/android-sbom.cdx.json` (~67 KB). The
`releaseRuntimeClasspath` graph includes AndroidX/Compose, libsignal, SQLCipher,
Firebase Messaging, Play Integrity, WorkManager and coroutines.

## 2026-12-31 re-run after report/recovery-cancel features

```text
android> .\gradlew.bat :app:bundleRelease :app:assembleRelease --no-daemon --stacktrace
BUILD SUCCESSFUL in 2m 43s
```

- `app-release.aab` 173.4 MB, updated 18:31;
- `app-release-unsigned.apk` 629.5 MB, updated 18:31;
- R8/lintVital/L8 completed; still unsigned (no production signing material).

## 2026-12-31 re-run after app icon/store assets

```text
android> .\gradlew.bat :app:bundleRelease :app:assembleRelease --no-daemon --stacktrace
BUILD SUCCESSFUL in 2m 50s
```

- R8/lintVital/L8 completed with the adaptive launcher icon and store assets;
- still unsigned; no production signing material.

## Still not verified

- production signing key/Play App Signing/Play Console upload;
- server-side Syft/SBOM job locally (CI `sbom` job uses anchore/sbom-action);
- SBOM signing, provenance/SLSA, independent validation/license gate;
- iOS build/SBOM (no Xcode);
- emulator instrumentation not rerun for this verification turn; last observed
  run remains 10 core tests, 0 failures.
