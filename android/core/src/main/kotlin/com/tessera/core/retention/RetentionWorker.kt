package com.tessera.core.retention

import android.app.NotificationManager
import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.tessera.core.storage.HardwareKeyUnavailableException
import com.tessera.core.storage.TesseraDatabase
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.concurrent.TimeUnit

/**
 * Background enforcement of the 7-day local retention. It opens the
 * hardware-encrypted SQLCipher DB, deletes expired rows, purges ciphertext
 * cache directories, cancels expired notification ids and compacts pages.
 *
 * OS background execution is best-effort; the same purge also runs on launch,
 * foreground and app background transitions via [RetentionScheduler] and UI
 * lifecycle hooks.
 */
class RetentionWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {
    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        var database: TesseraDatabase? = null
        try {
            database = TesseraDatabase.openProduction(applicationContext)
            val history = LocalHistory(database.writable)
            val result = history.purgeExpired()
            history.purgeTemporaryCache(applicationContext.cacheDir)
            val notificationManager = applicationContext.getSystemService(
                NotificationManager::class.java,
            )
            for (id in result.notificationIds) {
                notificationManager?.cancel(id.toInt())
            }
            if (result.deletedMessages + result.deletedAttachments +
                result.deletedChunks + result.deletedThumbnails > 0
            ) {
                database.vacuum()
            }
            Result.success()
        } catch (_: HardwareKeyUnavailableException) {
            // Production flow must not create a software key as a fallback.
            Result.failure()
        } catch (_: Exception) {
            Result.retry()
        } finally {
            database?.close()
        }
    }
}

object RetentionScheduler {
    const val PERIODIC_WORK_NAME = "tessera-retention-periodic"
    const val IMMEDIATE_WORK_NAME = "tessera-retention-immediate"
    private const val PERIOD_HOURS = 6L

    /** Schedule periodic background cleanup; call once per app process. */
    fun schedulePeriodic(context: Context) {
        val request = PeriodicWorkRequestBuilder<RetentionWorker>(
            PERIOD_HOURS,
            TimeUnit.HOURS,
        ).build()
        WorkManager.getInstance(context.applicationContext).enqueueUniquePeriodicWork(
            PERIODIC_WORK_NAME,
            ExistingPeriodicWorkPolicy.UPDATE,
            request,
        )
    }

    /** Launch/foreground/background hook: run the purge now. */
    fun purgeNow(context: Context) {
        val request = OneTimeWorkRequestBuilder<RetentionWorker>().build()
        WorkManager.getInstance(context.applicationContext).enqueueUniqueWork(
            IMMEDIATE_WORK_NAME,
            ExistingWorkPolicy.KEEP,
            request,
        )
    }
}
