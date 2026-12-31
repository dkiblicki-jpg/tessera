package com.tessera.app

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ProcessLifecycleOwner
import androidx.work.BackoffPolicy
import androidx.work.CoroutineWorker
import androidx.work.ExistingWorkPolicy
import androidx.work.OutOfQuotaPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.google.firebase.FirebaseApp
import com.google.firebase.FirebaseOptions
import com.google.firebase.messaging.FirebaseMessaging
import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import com.tessera.core.auth.AuthTokenStore
import com.tessera.core.auth.TesseraAuthClient
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.tasks.await

/**
 * FCM is initialized from build-time public identifiers (project/application
 * id, API key, sender id) rather than a checked-in google-services.json. The
 * API key is a public client identifier, not a server secret. If any value is
 * absent, push is disabled and the app still works with WS/polling.
 */
object FirebasePush {
    fun initialize(context: Context): Boolean {
        if (!configured()) return false
        if (FirebaseApp.getApps(context).isNotEmpty()) return true
        return runCatching {
            val options = FirebaseOptions.Builder()
                .setProjectId(BuildConfig.FCM_PROJECT_ID)
                .setApplicationId(BuildConfig.FCM_APPLICATION_ID)
                .setApiKey(BuildConfig.FCM_API_KEY)
                .setGcmSenderId(BuildConfig.FCM_SENDER_ID)
                .build()
            FirebaseApp.initializeApp(context, options)
            true
        }.getOrDefault(false)
    }

    fun isInitialized(context: Context): Boolean =
        FirebaseApp.getApps(context).isNotEmpty()

    private fun configured(): Boolean = listOf(
        BuildConfig.FCM_PROJECT_ID,
        BuildConfig.FCM_APPLICATION_ID,
        BuildConfig.FCM_API_KEY,
        BuildConfig.FCM_SENDER_ID,
    ).all { it.isNotBlank() }
}

interface PushRegistrar {
    /** Register the current FCM token when the local device is active. */
    suspend fun syncIfActive()

    /** Called by FirebaseMessagingService.onNewToken. */
    suspend fun registerToken(token: String)

    /** Best-effort removal before logout; must never contain a token in logs. */
    suspend fun unregister()
}

class FirebasePushRegistrar(
    private val context: Context,
    private val authClient: TesseraAuthClient,
    private val credentials: AuthTokenStore,
    private val preferences: SessionPreferences,
) : PushRegistrar {
    override suspend fun syncIfActive() {
        if (!eligible()) return
        if (!FirebasePush.isInitialized(context)) return
        val token = FirebaseMessaging.getInstance().token.await()
        registerToken(token)
    }

    override suspend fun registerToken(token: String) {
        if (!eligible() || token.isBlank()) return
        authClient.registerPushToken("fcm", token)
    }

    override suspend fun unregister() {
        if (credentials.load() == null) return
        runCatching { authClient.deletePushToken() }
    }

    private fun eligible(): Boolean =
        preferences.deviceStatus() == "active" && credentials.load() != null
}

class TesseraFirebaseMessagingService : FirebaseMessagingService() {
    override fun onNewToken(token: String) {
        val app = application as? TesseraApplication ?: return
        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            val dependencies = app.dependenciesResult.getOrNull() ?: return@launch
            runCatching { dependencies.push.registerToken(token) }
        }
    }

    override fun onMessageReceived(message: RemoteMessage) {
        // The server payload is data-only and contains exactly {t: "wake"}.
        // Never display or persist arbitrary FCM content.
        if (message.data["t"] != "wake") return
        ChatWakeWorker.enqueue(applicationContext)
    }
}

class ChatWakeWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {
    override suspend fun doWork(): Result {
        val app = applicationContext as? TesseraApplication ?: return Result.failure()
        val dependencies = app.dependenciesResult.getOrNull() ?: return Result.failure()
        if (dependencies.preferences.deviceStatus() != "active") return Result.success()
        val accountId = dependencies.preferences.accountId() ?: return Result.success()
        val deviceId = dependencies.preferences.deviceId()
        if (deviceId !in 1..127) return Result.success()
        return try {
            dependencies.devices.ensureOpen(accountId, deviceId)
            val backend = AndroidChatBackendFactory(
                authClient = dependencies.authClient,
                config = dependencies.config,
                devices = dependencies.devices,
                preferences = dependencies.preferences,
                operationMutex = app.chatMutex,
            ).create()
            try {
                val received = backend.receive()
                if (received.messages.isNotEmpty()) {
                    NotificationHelper.notifyNewMessages(applicationContext, received.messages.size)
                }
            } finally {
                backend.stop()
            }
            Result.success()
        } catch (_: Exception) {
            // WorkManager backoff; the next WS/poll/push remains a delivery hint.
            Result.retry()
        }
    }

    companion object {
        private const val UNIQUE_NAME = "tessera-chat-wake"

        fun enqueue(context: Context) {
            val request = OneTimeWorkRequestBuilder<ChatWakeWorker>()
                .setExpedited(OutOfQuotaPolicy.RUN_AS_NON_EXPEDITED_WORK_REQUEST)
                .setBackoffCriteria(
                    BackoffPolicy.EXPONENTIAL,
                    30,
                    TimeUnit.SECONDS,
                )
                .build()
            WorkManager.getInstance(context.applicationContext).enqueueUniqueWork(
                UNIQUE_NAME,
                ExistingWorkPolicy.REPLACE,
                request,
            )
        }
    }
}

object NotificationHelper {
    private const val CHANNEL_ID = "tessera_messages"
    private const val NOTIFICATION_ID = 1001

    /** Removes the single generic new-message notification. */
    fun cancel(context: Context) {
        NotificationManagerCompat.from(context).cancel(NOTIFICATION_ID)
    }

    fun createChannel(context: Context) {
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            "Messages",
            NotificationManager.IMPORTANCE_DEFAULT,
        ).apply {
            description = "Generic new-message notification (no sender or content)"
            setShowBadge(true)
        }
        manager.createNotificationChannel(channel)
    }

    fun notifyNewMessages(context: Context, count: Int) {
        if (ProcessLifecycleOwner.get().lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) {
            return
        }
        if (!NotificationManagerCompat.from(context).areNotificationsEnabled()) return
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS,
            ) != PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        val intent = Intent(context, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        val pending = PendingIntent.getActivity(
            context,
            0,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val text = if (count == 1) "New message" else "$count new messages"
        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle("Tessera")
            .setContentText(text)
            .setContentIntent(pending)
            .setAutoCancel(true)
            .setCategory(NotificationCompat.CATEGORY_MESSAGE)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .build()
        NotificationManagerCompat.from(context).notify(NOTIFICATION_ID, notification)
    }
}
