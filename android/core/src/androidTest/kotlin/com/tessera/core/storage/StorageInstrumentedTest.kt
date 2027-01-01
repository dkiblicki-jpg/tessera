package com.tessera.core.storage

import android.content.Context
import android.content.pm.ApplicationInfo
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.tessera.core.attachment.AttachmentCipher
import com.tessera.core.chat.ChatPeer
import com.tessera.core.contacts.LocalContacts
import com.tessera.core.retention.LocalHistory
import com.tessera.core.retention.RetentionPolicy
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.SecureRandom
import java.util.UUID

@RunWith(AndroidJUnit4::class)
class StorageInstrumentedTest {
    private lateinit var context: Context
    private lateinit var database: TesseraDatabase
    private lateinit var databaseName: String
    private val now = 1_900_000_000_000L

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        databaseName = "tessera-instrumented-${UUID.randomUUID()}.db"
        val dek = ByteArray(32).also { SecureRandom().nextBytes(it) }
        database = TesseraDatabase.openWithDek(context, dek, databaseName)
    }

    @After
    fun tearDown() {
        database.close()
        context.deleteDatabase(databaseName)
    }

    @Test
    fun sqlCipherStoreEncryptsAtRestAndBackupIsDisabled() {
        val history = LocalHistory(database.writable)
        history.insertMessage(
            id = "m1",
            conversationId = "c1",
            direction = "in",
            body = "plaintext-inside-sqlcipher",
            sentAt = now,
            receivedAt = now,
        )
        database.writable.rawQuery("PRAGMA secure_delete", null).use { cursor ->
            assertTrue(cursor.moveToFirst())
            assertTrue(cursor.getInt(0) == 1)
        }

        val file = context.getDatabasePath(databaseName)
        val header = file.inputStream().use { input ->
            val bytes = ByteArray(16)
            input.read(bytes)
            bytes
        }
        assertFalse(
            header.contentEquals("SQLite format 3\u0000".toByteArray(Charsets.US_ASCII)),
        )
        val appInfo = context.applicationInfo
        assertTrue(
            appInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP == 0,
        )
    }

    @Test
    fun purgeExpiredAtDeterministicClockRemovesMessagesAttachmentsChunksAndThumbnails() {
        val history = LocalHistory(database.writable)
        val expiredReceived = now - RetentionPolicy.TTL_MILLIS - 1
        val boundaryReceived = now - RetentionPolicy.TTL_MILLIS
        val aliveReceived = now - RetentionPolicy.TTL_MILLIS + 1

        createMessageWithAttachment(history, "expired", "c", expiredReceived, 101, expiredReceived)
        createMessageWithAttachment(history, "boundary", "c", boundaryReceived, 102, boundaryReceived)
        history.insertMessage(
            id = "alive",
            conversationId = "c",
            direction = "in",
            body = "still here",
            sentAt = aliveReceived,
            receivedAt = aliveReceived,
            notificationId = 103,
        )

        val result = history.purgeExpired(now)
        assertTrue(result.deletedMessages == 2)
        assertTrue(result.deletedAttachments == 2)
        assertTrue(result.deletedChunks == 2)
        assertTrue(result.deletedThumbnails == 2)
        assertTrue(result.notificationIds.containsAll(listOf(101L, 102L)))

        val remaining = history.loadMessages("c", now)
        assertTrue(remaining.map { it.id } == listOf("alive"))
        database.writable.rawQuery("SELECT count(*) FROM local_chunks", null).use { cursor ->
            assertTrue(cursor.moveToFirst())
            assertTrue(cursor.getInt(0) == 0)
        }
        database.writable.rawQuery("SELECT count(*) FROM local_attachments", null).use { cursor ->
            assertTrue(cursor.moveToFirst())
            assertTrue(cursor.getInt(0) == 0)
        }
    }

    @Test
    fun deleteConversationRemovesOnlyThatConversationAndItsDependents() {
        val history = LocalHistory(database.writable) { now }
        createMessageWithAttachment(history, "m-a", "a", now, 201, now)
        createMessageWithAttachment(history, "m-b", "b", now, 202, now)

        val result = history.deleteConversation("a")

        assertEquals(1, result.deletedMessages)
        assertEquals(1, result.deletedAttachments)
        assertEquals(1, result.deletedChunks)
        assertEquals(1, result.deletedThumbnails)
        assertEquals(listOf(201L), result.notificationIds)
        assertTrue(history.loadMessages("a", now + 1).isEmpty())
        assertEquals(1, history.loadMessages("b", now + 1).size)
        database.writable.rawQuery(
            "SELECT count(*) FROM local_chunks",
            null,
        ).use { cursor ->
            assertTrue(cursor.moveToFirst())
            assertEquals(1, cursor.getInt(0))
        }
        database.writable.rawQuery(
            "SELECT count(*) FROM local_attachments",
            null,
        ).use { cursor ->
            assertTrue(cursor.moveToFirst())
            assertEquals(1, cursor.getInt(0))
        }
        database.writable.rawQuery(
            "SELECT count(*) FROM pending_notifications WHERE notification_id = 201",
            null,
        ).use { cursor ->
            assertTrue(cursor.moveToFirst())
            assertEquals(0, cursor.getInt(0))
        }
    }

    @Test
    fun localBlocksPersistAndAreClearedWithContact() {
        val contacts = LocalContacts(database.writable) { now }
        val peer = ChatPeer(
            accountId = "11111111-1111-4111-8111-111111111111",
            deviceUuid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            signalDeviceId = 2,
            routingId = "AAAAAAAAAAAAAAAAAAAAAA",
        )
        contacts.upsert(peer, "Alice")
        contacts.block(peer.accountId)
        assertTrue(contacts.isBlocked(peer.accountId))
        assertEquals(setOf(peer.accountId), contacts.blockedAccountIds())

        contacts.unblock(peer.accountId)
        assertFalse(contacts.isBlocked(peer.accountId))
        assertTrue(contacts.blockedAccountIds().isEmpty())

        contacts.block(peer.accountId)
        contacts.delete(peer.accountId)
        assertFalse(contacts.isBlocked(peer.accountId))
    }

    @Test
    fun purgeAllRemovesHistoryButKeepsContactsAndBlocks() {
        val contacts = LocalContacts(database.writable) { now }
        val peer = ChatPeer(
            accountId = "11111111-1111-4111-8111-111111111111",
            deviceUuid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            signalDeviceId = 2,
            routingId = "AAAAAAAAAAAAAAAAAAAAAA",
        )
        contacts.upsert(peer, "Alice")
        contacts.block(peer.accountId)
        val history = LocalHistory(database.writable) { now }
        createMessageWithAttachment(history, "m-a", "a", now, 301, now)
        createMessageWithAttachment(history, "m-b", "b", now, 302, now)

        val result = history.purgeAll()

        assertEquals(2, result.deletedMessages)
        assertEquals(2, result.deletedAttachments)
        assertEquals(2, result.deletedChunks)
        assertEquals(2, result.deletedThumbnails)
        assertEquals(listOf(301L, 302L), result.notificationIds)
        assertTrue(history.loadMessages("a", now + 1).isEmpty())
        assertTrue(history.loadMessages("b", now + 1).isEmpty())
        assertEquals(1, contacts.list().size)
        assertTrue(contacts.isBlocked(peer.accountId))
    }

    @Test
    fun cacheDirectoriesAreRemoved() {
        val history = LocalHistory(database.writable)
        val attachments = File(context.cacheDir, "tessera-attachments").apply { mkdirs() }
        val thumbnails = File(context.cacheDir, "tessera-thumbnails").apply { mkdirs() }
        File(attachments, "chunk.bin").writeBytes(byteArrayOf(1, 2, 3))
        File(thumbnails, "thumb.bin").writeBytes(byteArrayOf(4, 5, 6))

        assertTrue(history.purgeTemporaryCache(context.cacheDir) >= 2)
        assertFalse(attachments.exists())
        assertFalse(thumbnails.exists())
    }

    @Test
    fun schemaV1UpgradesWithoutDroppingMessages() {
        val name = "tessera-migration-${UUID.randomUUID()}.db"
        val dek = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val first = TesseraDatabase.openWithDek(context, dek, name)
        first.writable.let { db ->
            LocalHistory(db) { now }.insertMessage(
                id = "keep",
                conversationId = "c",
                direction = "incoming",
                body = "stay",
                sentAt = now,
                receivedAt = now,
            )
            db.execSQL("DROP TABLE local_contacts")
            db.execSQL("DROP TABLE local_attachments")
            db.execSQL("DROP TABLE local_attachment_copies")
            db.execSQL(
                """
                CREATE TABLE local_attachments (
                    id TEXT PRIMARY KEY,
                    message_id TEXT NOT NULL,
                    file_id BLOB NOT NULL,
                    chunk_count INTEGER NOT NULL,
                    plaintext_size INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    file_name TEXT,
                    mime_type TEXT,
                    FOREIGN KEY(message_id) REFERENCES local_messages(id) ON DELETE CASCADE
                )
                """.trimIndent(),
            )
            db.execSQL("PRAGMA user_version=1")
        }
        first.close()

        val second = TesseraDatabase.openWithDek(context, dek, name)
        try {
            val contacts = LocalContacts(second.writable) { now }
            val peer = ChatPeer(
                accountId = "11111111-1111-4111-8111-111111111111",
                deviceUuid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                signalDeviceId = 2,
                routingId = "AAAAAAAAAAAAAAAAAAAAAA",
            )
            contacts.upsert(peer, "Bob")
            assertEquals("Bob", contacts.get(peer.accountId)?.displayName)
            val messages = LocalHistory(second.writable) { now }
                .loadMessages("c", now + 1)
            assertEquals(1, messages.size)
            assertEquals("stay", messages.single().body)
        } finally {
            second.close()
            context.deleteDatabase(name)
        }
    }

    @Test
    fun localContactsAndConversationSummariesUseSchemaV2() {
        val contacts = LocalContacts(database.writable) { now }
        val peer = ChatPeer(
            accountId = "11111111-1111-4111-8111-111111111111",
            deviceUuid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            signalDeviceId = 2,
            routingId = "AAAAAAAAAAAAAAAAAAAAAA",
        )
        contacts.upsert(peer, "Bob")
        contacts.rename(peer.accountId, "Bobby")
        assertEquals("Bobby", contacts.get(peer.accountId)?.displayName)
        contacts.upsert(peer, null)
        assertEquals("Bobby", contacts.get(peer.accountId)?.displayName)

        val history = LocalHistory(database.writable) { now }
        history.insertMessage(
            id = "m1",
            conversationId = peer.accountId,
            direction = "incoming",
            body = "first",
            sentAt = now,
            receivedAt = now,
        )
        history.insertMessage(
            id = "m2",
            conversationId = peer.accountId,
            direction = "outgoing",
            body = "second",
            sentAt = now + 1,
            receivedAt = now + 1,
        )
        val summaries = history.listConversations(now + 2)
        assertEquals(1, summaries.size)
        assertEquals("second", summaries.single().lastBody)
        assertEquals(TesseraDatabase.SCHEMA_VERSION, 7)
    }

    private fun createMessageWithAttachment(
        history: LocalHistory,
        id: String,
        conversationId: String,
        receivedAt: Long,
        notificationId: Long,
        expiresAtBase: Long,
    ) {
        history.insertMessage(
            id = id,
            conversationId = conversationId,
            direction = "in",
            body = "message-$id",
            sentAt = receivedAt,
            receivedAt = receivedAt,
            notificationId = notificationId,
        )
        val fileId = ByteArray(16) { id.hashCode().toByte() }
        val attachment = AttachmentCipher.encrypt(
            "attachment-$id".toByteArray(),
            "recipient".toByteArray(),
            fileId = fileId,
        )
        val expiresAt = RetentionPolicy.expiresAt(expiresAtBase)
        history.insertAttachment(
            id = "att-$id",
            messageId = id,
            fileId = attachment.manifest.fileId,
            chunkCount = attachment.manifest.chunkCount,
            plaintextSize = attachment.manifest.plaintextSize,
            expiresAt = expiresAt,
        )
        for (chunk in attachment.chunks) {
            history.insertChunk(
                fileId = attachment.manifest.fileId,
                index = chunk.index,
                ciphertext = chunk.data,
                expiresAt = expiresAt,
            )
        }
        history.insertThumbnail(
            fileId = attachment.manifest.fileId,
            ciphertext = byteArrayOf(7, 8, 9),
            expiresAt = expiresAt,
        )
        history.addPendingNotification(notificationId, expiresAt)
    }
}
