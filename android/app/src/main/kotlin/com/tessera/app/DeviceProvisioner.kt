package com.tessera.app

import android.content.Context
import com.tessera.core.TesseraCore
import com.tessera.core.auth.DeviceRegistrationFactory
import com.tessera.core.auth.DeviceRegistrationInput
import com.tessera.core.storage.TesseraDatabase
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

interface DeviceProvisioner {
    suspend fun ensureOpen(accountId: String, deviceId: Int)
    suspend fun provision(
        accountId: String,
        deviceId: Int,
        deviceName: String,
    ): DeviceRegistrationInput
    fun currentCore(): TesseraCore?
    fun wipe()
    fun close()
}

/**
 * Owns the single local SQLCipher database. The database is bound to exactly
 * one account id; a marker in private storage makes an account switch or a
 * partially cleared app state fail closed by deleting the old database instead
 * of inheriting its identity keys, Signal sessions or history.
 */
class AndroidDeviceProvisioner(context: Context) : DeviceProvisioner {
    private val appContext = context.applicationContext
    private val mutex = Mutex()
    private val marker = appContext.getSharedPreferences("tessera.local_device", Context.MODE_PRIVATE)
    private var core: TesseraCore? = null
    private var openAccountId: String? = null
    private var openDeviceId: Int? = null

    override suspend fun ensureOpen(accountId: String, deviceId: Int) {
        require(accountId.isNotBlank()) { "account id is required" }
        require(deviceId in 1..127) { "device id must be 1..127" }
        mutex.withLock {
            withContext(Dispatchers.IO) {
                val current = core
                if (current != null && openAccountId == accountId && openDeviceId == deviceId) {
                    return@withContext
                }
                if (current != null && openAccountId != accountId) {
                    runCatching { current.database.deleteAll() }
                    core = null
                    openAccountId = null
                    openDeviceId = null
                } else if (current != null) {
                    current.close()
                    core = null
                }

                val dbExists = appContext.getDatabasePath(TesseraDatabase.DEFAULT_NAME).exists()
                val markedAccount = marker.getString(KEY_ACCOUNT, null)
                if (dbExists && markedAccount != accountId) {
                    // No matching marker means the previous owner is unknown.
                    // Fail closed: never reuse another account's local store.
                    deleteDatabaseFiles()
                }

                val opened = TesseraCore.open(appContext, accountId, deviceId)
                core = opened
                openAccountId = accountId
                openDeviceId = deviceId
                marker.edit().putString(KEY_ACCOUNT, accountId).commit()
            }
        }
    }

    override suspend fun provision(
        accountId: String,
        deviceId: Int,
        deviceName: String,
    ): DeviceRegistrationInput {
        ensureOpen(accountId, deviceId)
        mutex.withLock {
            return withContext(Dispatchers.IO) {
                val open = core ?: throw IllegalStateException("TesseraCore is not open")
                DeviceRegistrationFactory(
                    sessions = open.sessions,
                    dpopKey = open.dpopKey,
                    deviceName = deviceName,
                    platform = "android",
                ).create()
            }
        }
    }

    override fun currentCore(): TesseraCore? = core

    override fun wipe() {
        deleteDatabaseFiles()
    }

    override fun close() {
        core?.close()
        core = null
        openAccountId = null
        openDeviceId = null
    }

    private fun deleteDatabaseFiles() {
        runCatching { core?.database?.deleteAll() }
        core = null
        openAccountId = null
        openDeviceId = null
        appContext.deleteDatabase(TesseraDatabase.DEFAULT_NAME)
        marker.edit().clear().commit()
    }

    private companion object {
        const val KEY_ACCOUNT = "account_id"
    }
}
