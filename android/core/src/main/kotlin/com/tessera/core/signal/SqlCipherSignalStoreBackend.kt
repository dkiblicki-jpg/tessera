package com.tessera.core.signal

import net.zetetic.database.sqlcipher.SQLiteDatabase

/**
 * SQLCipher implementation of the raw signal storage contract. Serialized
 * libsignal records are BLOBs inside the hardware-encrypted local database.
 */
class SqlCipherSignalStoreBackend(
    private val database: SQLiteDatabase,
) : SignalStoreBackend {

    @Synchronized
    override fun loadLocalIdentity(): ByteArray? =
        queryBlob("SELECT identity_key_pair FROM local_identity WHERE id=1")

    @Synchronized
    override fun storeLocalIdentity(serialized: ByteArray) {
        database.compileStatement(
            "INSERT OR REPLACE INTO local_identity (id, identity_key_pair, registration_id) " +
                "VALUES (1, ?, COALESCE((SELECT registration_id FROM local_identity WHERE id=1), 0))",
        ).use { statement ->
            statement.bindBlob(1, serialized)
            statement.executeInsert()
        }
    }

    @Synchronized
    override fun loadRegistrationId(): Int? {
        database.rawQuery("SELECT registration_id FROM local_identity WHERE id=1", null).use { cursor ->
            if (!cursor.moveToFirst()) return null
            val value = cursor.getInt(0)
            return if (value > 0) value else null
        }
    }

    @Synchronized
    override fun storeRegistrationId(registrationId: Int) {
        database.compileStatement(
            "UPDATE local_identity SET registration_id=? WHERE id=1",
        ).use { statement ->
            statement.bindLong(1, registrationId.toLong())
            statement.execute()
        }
    }

    @Synchronized
    override fun loadIdentity(address: String): StoredIdentity? {
        database.rawQuery(
            "SELECT identity_key, verified FROM identities WHERE address=?",
            arrayOf(address),
        ).use { cursor ->
            if (!cursor.moveToFirst()) return null
            return StoredIdentity(cursor.getBlob(0), cursor.getInt(1) == 1)
        }
    }

    @Synchronized
    override fun saveIdentity(
        address: String,
        key: ByteArray,
        now: Long,
    ): IdentitySaveResult {
        database.beginTransaction()
        try {
            val existing = loadIdentity(address)
            if (existing == null) {
                insertIdentity(address, key, verified = false)
                database.setTransactionSuccessful()
                return IdentitySaveResult(replaced = false, previousKey = null)
            }
            if (existing.key.contentEquals(key)) {
                database.setTransactionSuccessful()
                return IdentitySaveResult(replaced = false, previousKey = null)
            }
            insertIdentity(address, key, verified = false)
            insertKeyChange(address, existing.key, key, now)
            database.setTransactionSuccessful()
            return IdentitySaveResult(replaced = true, previousKey = existing.key)
        } finally {
            database.endTransaction()
        }
    }

    @Synchronized
    override fun keyChange(address: String): StoredKeyChange? {
        database.rawQuery(
            "SELECT old_key, new_key, detected_at, verified FROM key_changes WHERE address=?",
            arrayOf(address),
        ).use { cursor ->
            if (!cursor.moveToFirst()) return null
            return StoredKeyChange(
                oldKey = cursor.getBlob(0),
                newKey = cursor.getBlob(1),
                detectedAt = cursor.getLong(2),
                verified = cursor.getInt(3) == 1,
            )
        }
    }

    @Synchronized
    override fun markIdentityVerified(address: String) {
        database.beginTransaction()
        try {
            database.compileStatement("UPDATE identities SET verified=1 WHERE address=?").use {
                it.bindString(1, address)
                it.execute()
            }
            database.compileStatement("UPDATE key_changes SET verified=1 WHERE address=?").use {
                it.bindString(1, address)
                it.execute()
            }
            database.setTransactionSuccessful()
        } finally {
            database.endTransaction()
        }
    }

    @Synchronized
    override fun loadPreKey(id: Int): ByteArray? =
        queryBlob("SELECT record FROM prekeys WHERE id=?", id)

    @Synchronized
    override fun storePreKey(id: Int, record: ByteArray) {
        insertBlob("INSERT OR REPLACE INTO prekeys (id, record) VALUES (?, ?)", id, record)
    }

    @Synchronized
    override fun containsPreKey(id: Int): Boolean =
        exists("SELECT 1 FROM prekeys WHERE id=?", id)

    @Synchronized
    override fun removePreKey(id: Int) {
        database.execSQL("DELETE FROM prekeys WHERE id=?", arrayOf<Any>(id))
    }

    @Synchronized
    override fun loadSignedPreKey(id: Int): ByteArray? =
        queryBlob("SELECT record FROM signed_prekeys WHERE id=?", id)

    @Synchronized
    override fun loadSignedPreKeys(): List<ByteArray> =
        queryBlobList("SELECT record FROM signed_prekeys")

    @Synchronized
    override fun storeSignedPreKey(id: Int, record: ByteArray) {
        insertBlob("INSERT OR REPLACE INTO signed_prekeys (id, record) VALUES (?, ?)", id, record)
    }

    @Synchronized
    override fun containsSignedPreKey(id: Int): Boolean =
        exists("SELECT 1 FROM signed_prekeys WHERE id=?", id)

    @Synchronized
    override fun removeSignedPreKey(id: Int) {
        database.execSQL("DELETE FROM signed_prekeys WHERE id=?", arrayOf<Any>(id))
    }

    @Synchronized
    override fun loadKyberPreKey(id: Int): ByteArray? =
        queryBlob("SELECT record FROM kyber_prekeys WHERE id=?", id)

    @Synchronized
    override fun loadKyberPreKeys(): List<ByteArray> =
        queryBlobList("SELECT record FROM kyber_prekeys")

    @Synchronized
    override fun storeKyberPreKey(id: Int, record: ByteArray) {
        insertBlob(
            "INSERT OR REPLACE INTO kyber_prekeys (id, record, used) VALUES (?, ?, 0)",
            id,
            record,
        )
    }

    @Synchronized
    override fun containsKyberPreKey(id: Int): Boolean =
        exists("SELECT 1 FROM kyber_prekeys WHERE id=?", id)

    @Synchronized
    override fun markKyberPreKeyUsed(id: Int) {
        database.execSQL("UPDATE kyber_prekeys SET used=1 WHERE id=?", arrayOf<Any>(id))
    }

    @Synchronized
    override fun hasKyberPreKeyBeenUsed(id: Int): Boolean =
        exists("SELECT 1 FROM kyber_prekeys WHERE id=? AND used=1", id)

    @Synchronized
    override fun loadSession(address: String): ByteArray? =
        queryBlob("SELECT record FROM sessions WHERE address=?", address)

    @Synchronized
    override fun listSessionAddresses(): List<String> {
        val result = ArrayList<String>()
        database.rawQuery("SELECT address FROM sessions", null).use { cursor ->
            while (cursor.moveToNext()) result += cursor.getString(0)
        }
        return result
    }

    @Synchronized
    override fun storeSession(address: String, record: ByteArray) {
        insertBlob(
            "INSERT OR REPLACE INTO sessions (address, record) VALUES (?, ?)",
            address,
            record,
        )
    }

    @Synchronized
    override fun containsSession(address: String): Boolean =
        exists("SELECT 1 FROM sessions WHERE address=?", address)

    @Synchronized
    override fun deleteSession(address: String) {
        database.execSQL("DELETE FROM sessions WHERE address=?", arrayOf<Any>(address))
    }

    @Synchronized
    override fun deleteAllSessions(name: String) {
        val prefix = "$name:"
        val addresses = listSessionAddresses().filter { it.startsWith(prefix) }
        if (addresses.isEmpty()) return
        database.beginTransaction()
        try {
            for (address in addresses) {
                database.execSQL("DELETE FROM sessions WHERE address=?", arrayOf<Any>(address))
            }
            database.setTransactionSuccessful()
        } finally {
            database.endTransaction()
        }
    }

    @Synchronized
    override fun loadSenderKey(address: String, distributionId: String): ByteArray? {
        database.rawQuery(
            "SELECT record FROM sender_keys WHERE address=? AND distribution_id=?",
            arrayOf(address, distributionId),
        ).use { cursor ->
            if (!cursor.moveToFirst()) return null
            return cursor.getBlob(0)
        }
    }

    @Synchronized
    override fun storeSenderKey(address: String, distributionId: String, record: ByteArray) {
        database.compileStatement(
            "INSERT OR REPLACE INTO sender_keys (address, distribution_id, record) VALUES (?, ?, ?)",
        ).use { statement ->
            statement.bindString(1, address)
            statement.bindString(2, distributionId)
            statement.bindBlob(3, record)
            statement.executeInsert()
        }
    }

    private fun insertIdentity(address: String, key: ByteArray, verified: Boolean) {
        database.compileStatement(
            "INSERT OR REPLACE INTO identities (address, identity_key, verified) VALUES (?, ?, ?)",
        ).use { statement ->
            statement.bindString(1, address)
            statement.bindBlob(2, key)
            statement.bindLong(3, if (verified) 1 else 0)
            statement.executeInsert()
        }
    }

    private fun insertKeyChange(
        address: String,
        oldKey: ByteArray,
        newKey: ByteArray,
        detectedAt: Long,
    ) {
        database.compileStatement(
            "INSERT OR REPLACE INTO key_changes " +
                "(address, old_key, new_key, detected_at, verified) VALUES (?, ?, ?, ?, 0)",
        ).use { statement ->
            statement.bindString(1, address)
            statement.bindBlob(2, oldKey)
            statement.bindBlob(3, newKey)
            statement.bindLong(4, detectedAt)
            statement.executeInsert()
        }
    }

    private fun queryBlob(sql: String, vararg args: Any): ByteArray? {
        val selectionArgs = args.map { it.toString() }.toTypedArray()
        database.rawQuery(sql, selectionArgs).use { cursor ->
            if (!cursor.moveToFirst()) return null
            return cursor.getBlob(0)
        }
    }

    private fun queryBlobList(sql: String): List<ByteArray> {
        val result = ArrayList<ByteArray>()
        database.rawQuery(sql, null).use { cursor ->
            while (cursor.moveToNext()) result += cursor.getBlob(0)
        }
        return result
    }

    private fun exists(sql: String, vararg args: Any): Boolean {
        val selectionArgs = args.map { it.toString() }.toTypedArray()
        database.rawQuery(sql, selectionArgs).use { cursor ->
            return cursor.moveToFirst()
        }
    }

    private fun insertBlob(sql: String, id: Any, blob: ByteArray) {
        database.compileStatement(sql).use { statement ->
            if (id is String) {
                statement.bindString(1, id)
            } else {
                statement.bindLong(1, (id as Int).toLong())
            }
            statement.bindBlob(2, blob)
            statement.executeInsert()
        }
    }
}
