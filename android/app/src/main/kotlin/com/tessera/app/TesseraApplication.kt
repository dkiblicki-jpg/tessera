package com.tessera.app

import android.app.Application
import kotlinx.coroutines.sync.Mutex

class TesseraApplication : Application() {
    /**
     * Process-wide dependency graph. It is created once so foreground chat,
     * FCM wake workers and the notification service share one SQLCipher
     * database handle and one auth/token store. Failures are kept as a Result
     * so MainActivity can show the same fail-closed setup screen.
     */
    val serverConfigStore: ServerConfigStore by lazy {
        ServerConfigStore(applicationContext)
    }

    private var dependencies: Result<AppDependencies>? = null

    val dependenciesResult: Result<AppDependencies>
        get() {
            dependencies?.let { return it }
            val result = runCatching {
                val stored = serverConfigStore.load()
                    ?: throw AppConfigException("Server is not configured")
                AppDependencies.create(
                    applicationContext,
                    AppConfig.fromServerConfig(stored),
                )
            }
            dependencies = result
            return result
        }

    fun reloadDependencies() {
        dependencies = null
    }

    /** Serializes libsignal send/receive across foreground UI and push worker. */
    val chatMutex = Mutex()

    override fun onCreate() {
        super.onCreate()
        FirebasePush.initialize(this)
        NotificationHelper.createChannel(this)
    }
}
