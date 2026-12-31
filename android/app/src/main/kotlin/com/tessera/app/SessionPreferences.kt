package com.tessera.app

import android.content.Context
import java.security.SecureRandom

interface SessionPreferences {
    fun accountId(): String?
    fun deviceId(): Int
    fun deviceStatus(): String?
    fun deviceUuid(): String?
    fun routingId(): String?
    fun prekeyRefreshAt(): Long?
    fun savePrekeyRefreshAt(epochMillis: Long)
    fun save(accountId: String, deviceId: Int, status: String)
    fun saveDeviceIdentity(deviceUuid: String, routingId: String)
    fun updateStatus(status: String)
    fun clear()
    fun suggestNewDeviceId(): Int
}

class SharedPreferencesSessionStore(context: Context) : SessionPreferences {
    private val prefs = context.applicationContext
        .getSharedPreferences("tessera.session", Context.MODE_PRIVATE)
    private val random = SecureRandom()

    override fun accountId(): String? = prefs.getString(KEY_ACCOUNT, null)

    override fun deviceId(): Int = prefs.getInt(KEY_DEVICE_ID, 0)

    override fun deviceStatus(): String? = prefs.getString(KEY_STATUS, null)

    override fun deviceUuid(): String? = prefs.getString(KEY_DEVICE_UUID, null)

    override fun routingId(): String? = prefs.getString(KEY_ROUTING_ID, null)

    override fun prekeyRefreshAt(): Long? =
        if (prefs.contains(KEY_PREKEY_REFRESH_AT)) prefs.getLong(KEY_PREKEY_REFRESH_AT, 0L) else null

    override fun savePrekeyRefreshAt(epochMillis: Long) {
        prefs.edit().putLong(KEY_PREKEY_REFRESH_AT, epochMillis).commit()
    }

    override fun save(accountId: String, deviceId: Int, status: String) {
        prefs.edit()
            .putString(KEY_ACCOUNT, accountId)
            .putInt(KEY_DEVICE_ID, deviceId)
            .putString(KEY_STATUS, status)
            .remove(KEY_DEVICE_UUID)
            .remove(KEY_ROUTING_ID)
            .remove(KEY_PREKEY_REFRESH_AT)
            .commit()
    }

    override fun saveDeviceIdentity(deviceUuid: String, routingId: String) {
        prefs.edit()
            .putString(KEY_DEVICE_UUID, deviceUuid)
            .putString(KEY_ROUTING_ID, routingId)
            .commit()
    }

    override fun updateStatus(status: String) {
        prefs.edit().putString(KEY_STATUS, status).commit()
    }

    override fun clear() {
        prefs.edit().clear().commit()
    }

    /**
     * The server assigns the signal device id, but the local libsignal address
     * needs a value before the first registration call. Avoid the id of the
     * currently installed local device; a server-side collision or a mismatch
     * is surfaced by the auth API and is not hidden by retrying silently.
     */
    override fun suggestNewDeviceId(): Int {
        val local = deviceId()
        var candidate: Int
        do {
            candidate = 1 + random.nextInt(127)
        } while (candidate == local)
        return candidate
    }

    private companion object {
        const val KEY_ACCOUNT = "account_id"
        const val KEY_DEVICE_ID = "device_id"
        const val KEY_STATUS = "device_status"
        const val KEY_DEVICE_UUID = "device_uuid"
        const val KEY_ROUTING_ID = "routing_id"
        const val KEY_PREKEY_REFRESH_AT = "prekey_refresh_at"
    }
}
