package com.tessera.core.retention

import android.content.ContentValues
import net.zetetic.database.sqlcipher.SQLiteDatabase
import java.io.File

data class LocalAttachment(
    val id: String,
    val messageId: String,
    val fileId: ByteArray,
    val chunkCount: Int,
    val plaintextSize: Long,
    val fileName: String?,
    val mimeType: String?,
    val fileKey: ByteArray?,
    val ownerDevice: String?,
    val sha256: ByteArray?,
)

data class LocalChunk(
    val index: Int,
    val ciphertext: ByteArray,
)

/**
 * One per-device encrypted copy of an outgoing attachment. The primary copy is
 * also stored in local_attachments for the UI; this table keeps every target
 * (including self-sync targets) so a retry can re-upload each copy.
 */
data class LocalAttachmentCopy(
    val messageId: String,
    val targetAccountId: String,
    val deviceUuid: String,
    val routingId: String,
    val signalDeviceId: Int,
    val sync: Boolean,
    val fileId: ByteArray,
    val chunkCount: Int,
    val plaintextSize: Long,
    val fileName: String?,
    val mimeType: String?,
    val fileKey: ByteArray,
    val sha256: ByteArray,
    val expiresAt: Long,
    val remoteAddress: String? = null,
)

/**
 * Local history/attachments inside the hardware-encrypted SQLCipher database.
 * Message plaintext and encrypted attachment chunks never leave the encrypted
 * DB in this class; no plaintext file cache is written.
 */
class LocalHistory(
    private val database: SQLiteDatabase,
    private val clock: () -> Long = { System.currentTimeMillis() },
) {
    fun insertMessage(
        id: String,
        conversationId: String,
        direction: String,
        body: String,
        sentAt: Long,
        receivedAt: Long,
        notificationId: Long? = null,
        status: String = "received",
    ): Long {
        val expiresAt = RetentionPolicy.expiresAt(receivedAt)
        val values = ContentValues().apply {
            put("id", id)
            put("conversation_id", conversationId)
            put("direction", direction)
            put("body", body)
            put("sent_at", sentAt)
            put("received_at", receivedAt)
            put("expires_at", expiresAt)
            if (notificationId != null) put("notification_id", notificationId)
            put("status", status)
        }
        // Relay redelivery and retry after a lost ack are expected. The
        // envelope id is the local primary key; a duplicate is a no-op.
        return database.insertWithOnConflict(
            "local_messages",
            null,
            values,
            SQLiteDatabase.CONFLICT_IGNORE,
        )
    }

    fun updateMessageStatus(id: String, status: String) {
        val values = ContentValues().apply { put("status", status) }
        database.update("local_messages", values, "id = ?", arrayOf(id))
    }

    fun insertAttachment(
        id: String,
        messageId: String,
        fileId: ByteArray,
        chunkCount: Int,
        plaintextSize: Long,
        expiresAt: Long,
        fileName: String? = null,
        mimeType: String? = null,
        fileKey: ByteArray? = null,
        ownerDevice: String? = null,
        sha256: ByteArray? = null,
    ) {
        val values = ContentValues().apply {
            put("id", id)
            put("message_id", messageId)
            put("file_id", fileId)
            put("chunk_count", chunkCount)
            put("plaintext_size", plaintextSize)
            put("expires_at", expiresAt)
            if (fileName != null) put("file_name", fileName)
            if (mimeType != null) put("mime_type", mimeType)
            if (fileKey != null) put("file_key", fileKey)
            if (ownerDevice != null) put("owner_device", ownerDevice)
            if (sha256 != null) put("sha256", sha256)
        }
        database.insertWithOnConflict(
            "local_attachments",
            null,
            values,
            SQLiteDatabase.CONFLICT_IGNORE,
        )
    }

    fun insertAttachmentCopy(copy: LocalAttachmentCopy) {
        val values = ContentValues().apply {
            put("message_id", copy.messageId)
            put("target_account_id", copy.targetAccountId)
            put("device_uuid", copy.deviceUuid)
            put("routing_id", copy.routingId)
            put("signal_device_id", copy.signalDeviceId)
            put("sync", if (copy.sync) 1 else 0)
            put("file_id", copy.fileId)
            put("chunk_count", copy.chunkCount)
            put("plaintext_size", copy.plaintextSize)
            put("expires_at", copy.expiresAt)
            if (copy.fileName != null) put("file_name", copy.fileName)
            if (copy.mimeType != null) put("mime_type", copy.mimeType)
            put("file_key", copy.fileKey)
            put("sha256", copy.sha256)
            if (copy.remoteAddress != null) {
                put("target_remote_address", copy.remoteAddress)
            }
        }
        database.insertWithOnConflict(
            "local_attachment_copies",
            null,
            values,
            SQLiteDatabase.CONFLICT_IGNORE,
        )
    }

    fun attachmentCopies(messageId: String): List<LocalAttachmentCopy> {
        val result = ArrayList<LocalAttachmentCopy>()
        database.rawQuery(
            """
            SELECT message_id, target_account_id, device_uuid, routing_id,
                   signal_device_id, sync, file_id, chunk_count, plaintext_size,
                   file_name, mime_type, file_key, sha256, expires_at,
                   target_remote_address
              FROM local_attachment_copies
             WHERE message_id = ?
             ORDER BY sync ASC, device_uuid ASC
            """.trimIndent(),
            arrayOf(messageId),
        ).use { cursor ->
            while (cursor.moveToNext()) {
                result += LocalAttachmentCopy(
                    messageId = cursor.getString(0),
                    targetAccountId = cursor.getString(1),
                    deviceUuid = cursor.getString(2),
                    routingId = cursor.getString(3),
                    signalDeviceId = cursor.getInt(4),
                    sync = cursor.getInt(5) != 0,
                    fileId = cursor.getBlob(6),
                    chunkCount = cursor.getInt(7),
                    plaintextSize = cursor.getLong(8),
                    fileName = if (cursor.isNull(9)) null else cursor.getString(9),
                    mimeType = if (cursor.isNull(10)) null else cursor.getString(10),
                    fileKey = cursor.getBlob(11),
                    sha256 = cursor.getBlob(12),
                    expiresAt = cursor.getLong(13),
                    remoteAddress = if (cursor.isNull(14)) null else cursor.getString(14),
                )
            }
        }
        return result
    }

    fun insertChunk(
        fileId: ByteArray,
        index: Int,
        ciphertext: ByteArray,
        expiresAt: Long,
    ) {
        val values = ContentValues().apply {
            put("file_id", fileId)
            put("idx", index)
            put("ciphertext", ciphertext)
            put("expires_at", expiresAt)
        }
        database.insertWithOnConflict(
            "local_chunks",
            null,
            values,
            SQLiteDatabase.CONFLICT_IGNORE,
        )
    }

    fun attachmentForMessage(messageId: String): LocalAttachment? {
        database.rawQuery(
            """
            SELECT id, message_id, file_id, chunk_count, plaintext_size,
                   file_name, mime_type, file_key, owner_device, sha256
              FROM local_attachments
             WHERE message_id = ?
             LIMIT 1
            """.trimIndent(),
            arrayOf(messageId),
        ).use { cursor ->
            if (!cursor.moveToFirst()) return null
            return LocalAttachment(
                id = cursor.getString(0),
                messageId = cursor.getString(1),
                fileId = cursor.getBlob(2),
                chunkCount = cursor.getInt(3),
                plaintextSize = cursor.getLong(4),
                fileName = if (cursor.isNull(5)) null else cursor.getString(5),
                mimeType = if (cursor.isNull(6)) null else cursor.getString(6),
                fileKey = if (cursor.isNull(7)) null else cursor.getBlob(7),
                ownerDevice = if (cursor.isNull(8)) null else cursor.getString(8),
                sha256 = if (cursor.isNull(9)) null else cursor.getBlob(9),
            )
        }
    }

    fun chunks(fileId: ByteArray): List<LocalChunk> {
        val result = ArrayList<LocalChunk>()
        database.rawQuery(
            """
            SELECT idx, ciphertext
              FROM local_chunks
             WHERE file_id = ?
             ORDER BY idx ASC
            """.trimIndent(),
            arrayOf(fileId),
        ).use { cursor ->
            while (cursor.moveToNext()) {
                result += LocalChunk(cursor.getInt(0), cursor.getBlob(1))
            }
        }
        return result
    }

    fun insertThumbnail(
        fileId: ByteArray,
        ciphertext: ByteArray,
        expiresAt: Long,
    ) {
        val values = ContentValues().apply {
            put("file_id", fileId)
            put("ciphertext", ciphertext)
            put("expires_at", expiresAt)
        }
        database.insertOrThrow("local_thumbnails", null, values)
    }

    fun addPendingNotification(notificationId: Long, expiresAt: Long) {
        val values = ContentValues().apply {
            put("notification_id", notificationId)
            put("expires_at", expiresAt)
        }
        database.insertWithOnConflict(
            "pending_notifications",
            null,
            values,
            SQLiteDatabase.CONFLICT_REPLACE,
        )
    }

    fun loadMessages(conversationId: String, now: Long = clock()): List<LocalMessage> {
        val result = ArrayList<LocalMessage>()
        database.rawQuery(
            """
            SELECT id, conversation_id, direction, body, sent_at, received_at,
                   expires_at, notification_id, status
              FROM local_messages
             WHERE conversation_id = ? AND expires_at > ?
             ORDER BY sent_at ASC, id ASC
            """.trimIndent(),
            arrayOf(conversationId, now.toString()),
        ).use { cursor ->
            while (cursor.moveToNext()) {
                result += LocalMessage(
                    id = cursor.getString(0),
                    conversationId = cursor.getString(1),
                    direction = cursor.getString(2),
                    body = cursor.getString(3),
                    sentAt = cursor.getLong(4),
                    receivedAt = cursor.getLong(5),
                    expiresAt = cursor.getLong(6),
                    notificationId = if (cursor.isNull(7)) null else cursor.getLong(7),
                    status = cursor.getString(8),
                )
            }
        }
        return result
    }

    fun getMessage(id: String, now: Long = clock()): LocalMessage? {
        database.rawQuery(
            """
            SELECT id, conversation_id, direction, body, sent_at, received_at,
                   expires_at, notification_id, status
              FROM local_messages
             WHERE id = ? AND expires_at > ?
            """.trimIndent(),
            arrayOf(id, now.toString()),
        ).use { cursor ->
            if (!cursor.moveToFirst()) return null
            return LocalMessage(
                id = cursor.getString(0),
                conversationId = cursor.getString(1),
                direction = cursor.getString(2),
                body = cursor.getString(3),
                sentAt = cursor.getLong(4),
                receivedAt = cursor.getLong(5),
                expiresAt = cursor.getLong(6),
                notificationId = if (cursor.isNull(7)) null else cursor.getLong(7),
                status = cursor.getString(8),
            )
        }
    }

    /**
     * One latest message per conversation, newest first. Based only on the
     * still-retained window; this is the chat-list source, not server history.
     */
    fun listConversations(now: Long = clock()): List<ConversationSummary> {
        val result = ArrayList<ConversationSummary>()
        val seen = HashSet<String>()
        database.rawQuery(
            """
            SELECT conversation_id, body, sent_at, direction
              FROM local_messages
             WHERE expires_at > ?
             ORDER BY sent_at DESC, id DESC
            """.trimIndent(),
            arrayOf(now.toString()),
        ).use { cursor ->
            while (cursor.moveToNext()) {
                val conversationId = cursor.getString(0)
                if (!seen.add(conversationId)) continue
                result += ConversationSummary(
                    conversationId = conversationId,
                    lastBody = cursor.getString(1),
                    lastSentAt = cursor.getLong(2),
                    lastDirection = cursor.getString(3),
                )
            }
        }
        return result
    }

    /**
     * Explicit local-only deletion of one conversation: messages, attachment
     * rows/copies/chunks/thumbnails and matching pending notification ids.
     * No server request is made; the relay's opaque envelopes are independent.
     */
    fun deleteConversation(conversationId: String): PurgeResult {
        database.beginTransaction()
        try {
            val messageIds = ArrayList<String>()
            val notificationIds = LinkedHashSet<Long>()
            database.rawQuery(
                "SELECT id, notification_id FROM local_messages WHERE conversation_id = ?",
                arrayOf(conversationId),
            ).use { cursor ->
                while (cursor.moveToNext()) {
                    messageIds += cursor.getString(0)
                    if (!cursor.isNull(1)) notificationIds += cursor.getLong(1)
                }
            }
            if (messageIds.isEmpty()) {
                database.setTransactionSuccessful()
                return PurgeResult()
            }
            val placeholders = messageIds.joinToString(",") { "?" }
            val args = messageIds.toTypedArray()
            val deletedChunks = database.delete(
                "local_chunks",
                """
                file_id IN (SELECT file_id FROM local_attachments WHERE message_id IN ($placeholders))
                OR file_id IN (SELECT file_id FROM local_attachment_copies WHERE message_id IN ($placeholders))
                """.trimIndent(),
                args + args,
            )
            val deletedThumbnails = database.delete(
                "local_thumbnails",
                """
                file_id IN (SELECT file_id FROM local_attachments WHERE message_id IN ($placeholders))
                OR file_id IN (SELECT file_id FROM local_attachment_copies WHERE message_id IN ($placeholders))
                """.trimIndent(),
                args + args,
            )
            val deletedAttachments = database.delete(
                "local_attachments",
                "message_id IN ($placeholders)",
                args,
            ) + database.delete(
                "local_attachment_copies",
                "message_id IN ($placeholders)",
                args,
            )
            val deletedMessages = database.delete(
                "local_messages",
                "conversation_id = ?",
                arrayOf(conversationId),
            )
            if (notificationIds.isNotEmpty()) {
                val notificationPlaceholders = notificationIds.joinToString(",") { "?" }
                database.delete(
                    "pending_notifications",
                    "notification_id IN ($notificationPlaceholders)",
                    notificationIds.map { it.toString() }.toTypedArray(),
                )
            }
            database.setTransactionSuccessful()
            return PurgeResult(
                deletedMessages = deletedMessages,
                deletedAttachments = deletedAttachments,
                deletedChunks = deletedChunks,
                deletedThumbnails = deletedThumbnails,
                notificationIds = notificationIds.toList(),
            )
        } finally {
            database.endTransaction()
        }
    }

    /**
     * Deletes every message/attachment/thumbnail/chunk whose expires_at is at
     * or before [now], plus dependent/orphan attachment rows and pending
     * notification ids. Returns ids the caller must cancel from the
     * notification shade. This is deterministic because all time is passed in;
     * the worker uses the system clock, tests can inject one.
     */
    fun purgeExpired(now: Long = clock()): PurgeResult {
        database.beginTransaction()
        try {
            val expiredMessages = ArrayList<Pair<String, Long?>>()
            database.rawQuery(
                "SELECT id, notification_id FROM local_messages WHERE expires_at <= ?",
                arrayOf(now.toString()),
            ).use { cursor ->
                while (cursor.moveToNext()) {
                    expiredMessages += cursor.getString(0) to
                        if (cursor.isNull(1)) null else cursor.getLong(1)
                }
            }

            val expiredMessageIds = expiredMessages.map { it.first }
            val notificationIds = LinkedHashSet<Long>()
            expiredMessages.mapNotNullTo(notificationIds) { it.second }
            database.rawQuery(
                "SELECT notification_id FROM pending_notifications WHERE expires_at <= ?",
                arrayOf(now.toString()),
            ).use { cursor ->
                while (cursor.moveToNext()) notificationIds += cursor.getLong(0)
            }

            // Chunks/thumbnails are ciphertext only and are always dependent on
            // the attachment metadata. Remove both expired rows and orphans.
            val deletedChunks = database.delete(
                "local_chunks",
                """
                expires_at <= ? OR (
                    file_id NOT IN (SELECT file_id FROM local_attachments)
                    AND file_id NOT IN (SELECT file_id FROM local_attachment_copies)
                )
                """.trimIndent(),
                arrayOf(now.toString()),
            )
            val deletedThumbnails = database.delete(
                "local_thumbnails",
                """
                expires_at <= ? OR (
                    file_id NOT IN (SELECT file_id FROM local_attachments)
                    AND file_id NOT IN (SELECT file_id FROM local_attachment_copies)
                )
                """.trimIndent(),
                arrayOf(now.toString()),
            )

            var deletedAttachments = 0
            if (expiredMessageIds.isNotEmpty()) {
                val placeholders = expiredMessageIds.joinToString(",") { "?" }
                deletedAttachments += database.delete(
                    "local_attachments",
                    "expires_at <= ? OR message_id IN ($placeholders)",
                    (listOf(now.toString()) + expiredMessageIds).toTypedArray(),
                )
            } else {
                deletedAttachments += database.delete(
                    "local_attachments",
                    "expires_at <= ?",
                    arrayOf(now.toString()),
                )
            }
            // Attachments whose parent message disappeared without an expiry
            // match (e.g. an explicit delete from UI) must not keep ciphertext.
            deletedAttachments += database.delete(
                "local_attachments",
                "message_id NOT IN (SELECT id FROM local_messages)",
                null,
            )
            if (expiredMessageIds.isNotEmpty()) {
                val placeholders = expiredMessageIds.joinToString(",") { "?" }
                deletedAttachments += database.delete(
                    "local_attachment_copies",
                    "expires_at <= ? OR message_id IN ($placeholders)",
                    (listOf(now.toString()) + expiredMessageIds).toTypedArray(),
                )
            } else {
                deletedAttachments += database.delete(
                    "local_attachment_copies",
                    "expires_at <= ?",
                    arrayOf(now.toString()),
                )
            }
            deletedAttachments += database.delete(
                "local_attachment_copies",
                "message_id NOT IN (SELECT id FROM local_messages)",
                null,
            )

            val deletedMessages = database.delete(
                "local_messages",
                "expires_at <= ?",
                arrayOf(now.toString()),
            )
            database.delete(
                "pending_notifications",
                "expires_at <= ?",
                arrayOf(now.toString()),
            )
            database.setTransactionSuccessful()
            return PurgeResult(
                deletedMessages = deletedMessages,
                deletedAttachments = deletedAttachments,
                deletedChunks = deletedChunks,
                deletedThumbnails = deletedThumbnails,
                notificationIds = notificationIds.toList(),
            )
        } finally {
            database.endTransaction()
        }
    }

    /** Explicitly clears all retained messages and attachment ciphertext. */
    fun purgeAll(): PurgeResult {
        database.beginTransaction()
        try {
            val notificationIds = LinkedHashSet<Long>()
            database.rawQuery(
                "SELECT notification_id FROM local_messages WHERE notification_id IS NOT NULL",
                null,
            ).use { cursor ->
                while (cursor.moveToNext()) notificationIds += cursor.getLong(0)
            }
            database.rawQuery(
                "SELECT notification_id FROM pending_notifications",
                null,
            ).use { cursor ->
                while (cursor.moveToNext()) notificationIds += cursor.getLong(0)
            }
            val deletedChunks = database.delete("local_chunks", null, null)
            val deletedThumbnails = database.delete("local_thumbnails", null, null)
            val deletedAttachments = database.delete("local_attachments", null, null) +
                database.delete("local_attachment_copies", null, null)
            val deletedMessages = database.delete("local_messages", null, null)
            database.delete("pending_notifications", null, null)
            database.setTransactionSuccessful()
            return PurgeResult(
                deletedMessages = deletedMessages,
                deletedAttachments = deletedAttachments,
                deletedChunks = deletedChunks,
                deletedThumbnails = deletedThumbnails,
                notificationIds = notificationIds.toList(),
            )
        } finally {
            database.endTransaction()
        }
    }

    /**
     * Removes any attachment/thumbnail cache directories that may have been
     * created by a future attachment layer. This core only writes ciphertext
     * into SQLCipher, but the cleanup is part of the retention contract.
     */
    fun purgeTemporaryCache(cacheDir: File): Int {
        var deleted = 0
        for (name in CACHE_DIRS) {
            val directory = File(cacheDir, name)
            if (directory.exists()) {
                directory.walkBottomUp().forEach { file ->
                    if (file.delete()) deleted++
                }
            }
        }
        return deleted
    }

    companion object {
        private val CACHE_DIRS = listOf("tessera-attachments", "tessera-thumbnails")
    }
}

data class ConversationSummary(
    val conversationId: String,
    val lastBody: String,
    val lastSentAt: Long,
    val lastDirection: String,
)

data class LocalMessage(
    val id: String,
    val conversationId: String,
    val direction: String,
    val body: String,
    val sentAt: Long,
    val receivedAt: Long,
    val expiresAt: Long,
    val notificationId: Long?,
    val status: String,
)
