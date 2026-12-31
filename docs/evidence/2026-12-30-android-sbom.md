# Android CycloneDX SBOM evidence — 2026-12-30

Command:

```powershell
cd android
.\gradlew.bat :app:androidSbom --no-daemon
```

Result:

- `app/build/reports/android-sbom.cdx.json`
- CycloneDX 1.5 JSON, **169 components** (re-run 2026-12-31 after passkey
  management/labels; see [release hardening](2026-12-31-release-hardening.md))
- root application `com.tessera.app` version `0.1.0`; local `com.tessera:core:0.1.0`;
- includes AndroidX/Compose, libsignal-android 0.86.5, sqlcipher-android 4.17.0,
  Firebase Messaging, Play Integrity, WorkManager, coroutines and their transitive dependencies;
- `releaseRuntimeClasspath` resolution graph, not a mock or source-only list.

Implementation notes:

- The task is defined in `app/build.gradle.kts` and resolves the Gradle
  dependency graph plus project components. It intentionally does not use the
  CycloneDX Gradle plugin because the restricted build network cannot reliably
  reach the Gradle Plugin Portal; Google Maven/Maven Central remain the reviewed
  repositories.
- CI job `android-sbom` runs `:app:androidSbom` and uploads the JSON artifact.
- Server SBOM remains in the `sbom` job.

Not verified:

- independent SBOM validation/attestation pipeline, license policy gate or
  vulnerability correlation (OSV/Dependency-Track);
- native shared-library versions inside AARs are represented by their AAR
  coordinates, not disassembled native subcomponents;
- build provenance/SLSA and signature of the SBOM.
