# Android release build/signing hook evidence — 2026-12-30

Commands:

```powershell
cd android
.\gradlew.bat :app:assembleRelease --no-daemon
.\gradlew.bat :app:bundleRelease --no-daemon
```

Results:

- `:app:assembleRelease` → R8/minify/lintVital/package pass;
  `app-release-unsigned.apk` ~629 MB (all ABIs, unsigned);
- `:app:bundleRelease` → R8/lintVital/package pass;
  `app-release.aab` ~173 MB (App Bundle ABI splits), unsigned without env;
- debug APK ~670 MB (all ABIs, debug; current build includes Firebase Messaging).

Signing hook:

- `app/build.gradle.kts` requires all four `TESSERA_RELEASE_*` values or none;
  a partial configuration fails the build.
- When present, the release build signs the AAB/APK and uses the release
  signing config; when absent, CI produces an unsigned R8 artifact.
- The hook was verified locally with a temporary RSA keystore:
  `jarsigner -verify app-release.aab` reported `jar verified`. The temporary
  key and signed AAB were deleted; no signing material or signed artifact was
  committed. This is not a production key.
- Production key storage (HSM/KMS/Play App Signing), Play Console upload and
  store submission remain open.

Not verified:

- production signing/Play App Signing, Play Console upload, staged rollout;
- signed artifact install/update and app-update signing continuity;
- iOS archive/TestFlight (no Xcode).
