# Android FCM push-client evidence — 2026-12-30

Commands:

```powershell
cd android
.\gradlew.bat :app:testDebugUnitTest :app:assembleDebug :app:bundleRelease --no-daemon
```

Result:

- Android app: **19 JVM tests, 3 files, 0 failures**;
- debug APK ~670 MB; unsigned release AAB ~173 MB;
- R8/lintVital/package pass with Firebase Messaging dependency.

Implemented (client side; server push was already tested):

- `TesseraFirebaseMessagingService`: accepts only the generic data payload
  `{"t":"wake"}` and enqueues an expedited WorkManager job. It never displays or
  persists arbitrary FCM content.
- `ChatWakeWorker`: opens the existing account/device SQLCipher store, receives
  envelopes through `ChatBackend.receive()` under a process-wide chat mutex
  (shared with the foreground ViewModel), and posts a local generic notification
  when new messages exist.
- `NotificationHelper`: `tessera_messages` channel, generic text only, no
  sender/content, POST_NOTIFICATIONS permission on Android 13+, foreground
  suppression via `ProcessLifecycleOwner`.
- `PushRegistrar`: registers the FCM token through `/v1/push-tokens` (provider
  `fcm`) when the local device is active; `onNewToken` and auth Home transitions
  sync it; logout deletes it before clearing the session.
- `TesseraApplication`: process-wide dependencies and chat mutex.
- Build config: `FCM_PROJECT_ID`, `FCM_APPLICATION_ID`, `FCM_API_KEY`,
  `FCM_SENDER_ID`; no google-services.json and no server secret. Missing values
  disable push; WS/polling continue.
- Android 13 notification permission is requested once in MainActivity.

Not verified:

- real Firebase project, FCM token delivery, provider outage/rate limits;
- real background/Doze worker execution, notification permission UX, process
  death/recreation with WorkManager;
- foreground/push race and concurrent WorkManager/foreground session behavior on
  a physical device;
- APNs/iOS.
