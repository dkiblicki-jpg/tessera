package com.tessera.core.contacts

import android.content.ContentValues
import com.tessera.core.chat.ChatPeer
import net.zetetic.database.sqlcipher.SQLiteDatabase
import org.json.JSONArray
import org.json.JSONObject

/**
 * Local-only contact book. Names and routing ids never leave the encrypted
 * device database and are not uploaded. One row is one manual contact; its
 * other active devices are stored as a JSON list for recipient fan-out.
 */
data class LocalContact(
    val accountId: String,
    val routingId: String,
    val deviceUuid: String,
    val signalDeviceId: Int,
    val displayName: String?,
    val otherDevices: List<ChatPeer> = emptyList(),
    val remoteAddress: String? = null,
) {
    fun toPeer(): ChatPeer = ChatPeer(
        accountId = accountId,
        deviceUuid = deviceUuid,
        signalDeviceId = signalDeviceId,
        routingId = routingId,
        otherDevices = otherDevices,
        remoteAddress = remoteAddress,
    )
}

class LocalContacts(
    private val database: SQLiteDatabase,
    private val clock: () -> Long = { System.currentTimeMillis() },
) {
    fun upsert(peer: ChatPeer, displayName: String? = null) {
        val name = displayName?.trim()?.takeIf { it.isNotEmpty() }
        database.execSQL(
            """
            INSERT INTO local_contacts
                (account_id, routing_id, device_uuid, signal_device_id,
                 display_name, other_devices, remote_address, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(account_id) DO UPDATE SET
                routing_id = excluded.routing_id,
                device_uuid = excluded.device_uuid,
                signal_device_id = excluded.signal_device_id,
                display_name = COALESCE(excluded.display_name, local_contacts.display_name),
                other_devices = CASE
                    WHEN excluded.other_devices = '[]' THEN local_contacts.other_devices
                    ELSE excluded.other_devices
                END,
                remote_address = COALESCE(excluded.remote_address, local_contacts.remote_address),
                updated_at = excluded.updated_at
            """.trimIndent(),
            arrayOf<Any?>(
                peer.accountId,
                peer.routingId,
                peer.deviceUuid,
                peer.signalDeviceId,
                name,
                encodeDevices(peer.otherDevices),
                peer.remoteAddress,
                clock(),
                clock(),
            ),
        )
    }

    fun list(): List<LocalContact> {
        val result = ArrayList<LocalContact>()
        database.rawQuery(
            """
            SELECT account_id, routing_id, device_uuid, signal_device_id, display_name,
                   other_devices, remote_address
              FROM local_contacts
             ORDER BY updated_at DESC, account_id ASC
            """.trimIndent(),
            null,
        ).use { cursor ->
            while (cursor.moveToNext()) {
                result += LocalContact(
                    accountId = cursor.getString(0),
                    routingId = cursor.getString(1),
                    deviceUuid = cursor.getString(2),
                    signalDeviceId = cursor.getInt(3),
                    displayName = if (cursor.isNull(4)) null else cursor.getString(4),
                    otherDevices = if (cursor.isNull(5)) {
                        emptyList()
                    } else {
                        decodeDevices(cursor.getString(5))
                    },
                    remoteAddress = if (cursor.isNull(6)) null else cursor.getString(6),
                )
            }
        }
        return result
    }

    fun get(accountId: String): LocalContact? {
        database.rawQuery(
            """
            SELECT account_id, routing_id, device_uuid, signal_device_id, display_name,
                   other_devices, remote_address
              FROM local_contacts WHERE account_id = ?
            """.trimIndent(),
            arrayOf(accountId),
        ).use { cursor ->
            if (!cursor.moveToFirst()) return null
            return LocalContact(
                accountId = cursor.getString(0),
                routingId = cursor.getString(1),
                deviceUuid = cursor.getString(2),
                signalDeviceId = cursor.getInt(3),
                displayName = if (cursor.isNull(4)) null else cursor.getString(4),
                otherDevices = if (cursor.isNull(5)) {
                    emptyList()
                } else {
                    decodeDevices(cursor.getString(5))
                },
                remoteAddress = if (cursor.isNull(6)) null else cursor.getString(6),
            )
        }
    }

    fun rename(accountId: String, displayName: String?) {
        val name = displayName?.trim()?.takeIf { it.isNotEmpty() }
        val values = ContentValues().apply {
            put("display_name", name)
            put("updated_at", clock())
        }
        database.update(
            "local_contacts",
            values,
            "account_id = ?",
            arrayOf(accountId),
        )
    }

    fun delete(accountId: String): Int {
        database.delete("local_blocks", "account_id = ?", arrayOf(accountId))
        return database.delete("local_contacts", "account_id = ?", arrayOf(accountId))
    }

    fun block(accountId: String) {
        val values = ContentValues().apply {
            put("account_id", accountId)
            put("blocked_at", clock())
        }
        database.insertWithOnConflict(
            "local_blocks",
            null,
            values,
            SQLiteDatabase.CONFLICT_REPLACE,
        )
    }

    fun unblock(accountId: String) {
        database.delete("local_blocks", "account_id = ?", arrayOf(accountId))
    }

    fun isBlocked(accountId: String): Boolean {
        database.rawQuery(
            "SELECT 1 FROM local_blocks WHERE account_id = ? LIMIT 1",
            arrayOf(accountId),
        ).use { cursor ->
            return cursor.moveToFirst()
        }
    }

    fun blockedAccountIds(): Set<String> {
        val result = HashSet<String>()
        database.rawQuery("SELECT account_id FROM local_blocks", null).use { cursor ->
            while (cursor.moveToNext()) result += cursor.getString(0)
        }
        return result
    }

    private fun encodeDevices(devices: List<ChatPeer>): String {
        val array = JSONArray()
        devices.forEach { device ->
            array.put(
                JSONObject()
                    .put("account_id", device.accountId)
                    .put("device_uuid", device.deviceUuid)
                    .put("routing_id", device.routingId)
                    .put("signal_device_id", device.signalDeviceId),
            )
        }
        return array.toString()
    }

    private fun decodeDevices(text: String): List<ChatPeer> {
        val array = JSONArray(text)
        return (0 until array.length()).map { index ->
            val item = array.getJSONObject(index)
            ChatPeer(
                accountId = item.getString("account_id"),
                deviceUuid = item.getString("device_uuid"),
                routingId = item.getString("routing_id"),
                signalDeviceId = item.getInt("signal_device_id"),
            )
        }
    }
}
