import Foundation

/// Encrypted local message history. Retention is enforced on write and on
/// every purge; SQLCipher encrypts the page store with the SE-wrapped DEK.
public final class LocalHistory: ChatHistory {
    private let database: SQLCipherDatabase
    public let policy: RetentionPolicy

    public init(database: SQLCipherDatabase, policy: RetentionPolicy = .init()) throws {
        self.database = database
        self.policy = policy
        try database.execute("""
            CREATE TABLE IF NOT EXISTS local_messages (
                id TEXT PRIMARY KEY NOT NULL,
                conversation_id TEXT NOT NULL,
                direction TEXT NOT NULL,
                body BLOB NOT NULL,
                received_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                status TEXT NOT NULL DEFAULT 'sent'
            )
            """)
        try? database.execute(
            "ALTER TABLE local_messages ADD COLUMN status TEXT NOT NULL DEFAULT 'sent'"
        )
        try database.execute("""
            CREATE INDEX IF NOT EXISTS local_messages_conversation_received
            ON local_messages(conversation_id, received_at)
            """)
        try database.execute("""
            CREATE TABLE IF NOT EXISTS local_attachments (
                message_id TEXT PRIMARY KEY NOT NULL,
                file_id BLOB NOT NULL,
                chunk_count INTEGER NOT NULL,
                plaintext_size INTEGER NOT NULL,
                file_name TEXT,
                mime_type TEXT,
                file_key BLOB NOT NULL,
                owner_device TEXT NOT NULL,
                sha256 BLOB NOT NULL,
                expires_at REAL NOT NULL
            )
            """)
        try database.execute("""
            CREATE TABLE IF NOT EXISTS local_attachment_chunks (
                file_id BLOB NOT NULL,
                idx INTEGER NOT NULL,
                ciphertext BLOB NOT NULL,
                expires_at REAL NOT NULL,
                PRIMARY KEY (file_id, idx)
            )
            """)
        try database.execute("""
            CREATE TABLE IF NOT EXISTS local_attachment_copies (
                message_id TEXT NOT NULL,
                target_account_id TEXT NOT NULL,
                device_uuid TEXT NOT NULL,
                routing_id TEXT NOT NULL,
                signal_device_id INTEGER NOT NULL,
                sync INTEGER NOT NULL,
                file_id BLOB NOT NULL,
                chunk_count INTEGER NOT NULL,
                plaintext_size INTEGER NOT NULL,
                file_name TEXT,
                mime_type TEXT,
                file_key BLOB NOT NULL,
                sha256 BLOB NOT NULL,
                expires_at REAL NOT NULL,
                PRIMARY KEY (message_id, device_uuid)
            )
            """)
    }

    public func insert(_ message: LocalMessage) throws {
        let expiresAt = min(
            message.expiresAt.timeIntervalSince1970,
            policy.expiresAt(receivedAt: message.receivedAt).timeIntervalSince1970
        )
        try database.execute(
            """
            INSERT INTO local_messages
                (id, conversation_id, direction, body, received_at, expires_at, status)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                conversation_id = excluded.conversation_id,
                direction = excluded.direction,
                body = excluded.body,
                received_at = excluded.received_at,
                expires_at = excluded.expires_at,
                status = excluded.status
            """,
            [
                .text(message.id),
                .text(message.conversationID),
                .text(message.direction.rawValue),
                .blob(message.body),
                .real(message.receivedAt.timeIntervalSince1970),
                .real(expiresAt),
                .text(message.status),
            ]
        )
    }

    public func messages(conversationID: String, now: Date = Date()) throws -> [LocalMessage] {
        let rows = try database.query(
            """
            SELECT id, conversation_id, direction, body, received_at, expires_at, status
            FROM local_messages
            WHERE conversation_id = ? AND expires_at > ?
            ORDER BY received_at ASC
            """,
            [.text(conversationID), .real(now.timeIntervalSince1970)]
        )
        return rows.compactMap { row in
            guard let id = row["id"]?.textValue,
                  let directionRaw = row["direction"]?.textValue,
                  let direction = MessageDirection(rawValue: directionRaw),
                  let body = row["body"]?.blobValue,
                  let received = row["received_at"]?.realValue,
                  let expires = row["expires_at"]?.realValue,
                  let status = row["status"]?.textValue else {
                return nil
            }
            return LocalMessage(
                id: id,
                conversationID: conversationID,
                direction: direction,
                body: body,
                receivedAt: Date(timeIntervalSince1970: received),
                expiresAt: Date(timeIntervalSince1970: expires),
                status: status
            )
        }
    }

    public func conversations(now: Date = Date()) throws -> [ConversationSummary] {
        let rows = try database.query(
            """
            SELECT m.id, m.conversation_id, m.body, m.received_at, m.direction, m.status
            FROM local_messages m
            WHERE m.expires_at > ?
              AND m.received_at = (
                SELECT MAX(x.received_at) FROM local_messages x
                WHERE x.conversation_id = m.conversation_id AND x.expires_at > ?
              )
            ORDER BY m.received_at DESC
            """,
            [
                .real(now.timeIntervalSince1970),
                .real(now.timeIntervalSince1970),
            ]
        )
        return rows.compactMap { row in
            guard let conversation = row["conversation_id"]?.textValue,
                  let messageId = row["id"]?.textValue,
                  let body = row["body"]?.blobValue,
                  let received = row["received_at"]?.realValue,
                  let directionRaw = row["direction"]?.textValue,
                  let direction = MessageDirection(rawValue: directionRaw),
                  let status = row["status"]?.textValue else {
                return nil
            }
            return ConversationSummary(
                conversationID: conversation,
                lastMessageID: messageId,
                lastBody: body,
                lastReceivedAt: Date(timeIntervalSince1970: received),
                lastDirection: direction,
                lastStatus: status
            )
        }
    }

    public func getMessage(id: String) throws -> LocalMessage? {
        let rows = try database.query(
            """
            SELECT id, conversation_id, direction, body, received_at, expires_at, status
            FROM local_messages WHERE id = ?
            """,
            [.text(id)]
        )
        guard let row = rows.first,
              let conversation = row["conversation_id"]?.textValue,
              let directionRaw = row["direction"]?.textValue,
              let direction = MessageDirection(rawValue: directionRaw),
              let body = row["body"]?.blobValue,
              let received = row["received_at"]?.realValue,
              let expires = row["expires_at"]?.realValue,
              let status = row["status"]?.textValue else {
            return nil
        }
        return LocalMessage(
            id: id,
            conversationID: conversation,
            direction: direction,
            body: body,
            receivedAt: Date(timeIntervalSince1970: received),
            expiresAt: Date(timeIntervalSince1970: expires),
            status: status
        )
    }

    public func updateMessageStatus(id: String, status: String) throws {
        try database.execute(
            "UPDATE local_messages SET status = ? WHERE id = ?",
            [.text(status), .text(id)]
        )
    }

    public func insertAttachment(_ attachment: LocalAttachment) throws {
        try database.execute(
            """
            INSERT INTO local_attachments
                (message_id, file_id, chunk_count, plaintext_size, file_name, mime_type,
                 file_key, owner_device, sha256, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(message_id) DO UPDATE SET
                file_id = excluded.file_id,
                chunk_count = excluded.chunk_count,
                plaintext_size = excluded.plaintext_size,
                file_name = excluded.file_name,
                mime_type = excluded.mime_type,
                file_key = excluded.file_key,
                owner_device = excluded.owner_device,
                sha256 = excluded.sha256,
                expires_at = excluded.expires_at
            """,
            [
                .text(attachment.messageId),
                .blob(attachment.fileId),
                .integer(Int64(attachment.chunkCount)),
                .integer(Int64(attachment.plaintextSize)),
                attachment.fileName.map(SQLCipherValue.text) ?? .null,
                attachment.mimeType.map(SQLCipherValue.text) ?? .null,
                .blob(attachment.fileKey),
                .text(attachment.ownerDevice),
                .blob(attachment.sha256),
                .real(attachment.expiresAt.timeIntervalSince1970),
            ]
        )
    }

    public func insertChunk(_ chunk: LocalAttachmentChunk) throws {
        try database.execute(
            """
            INSERT INTO local_attachment_chunks (file_id, idx, ciphertext, expires_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(file_id, idx) DO UPDATE SET
                ciphertext = excluded.ciphertext,
                expires_at = excluded.expires_at
            """,
            [
                .blob(chunk.fileId),
                .integer(Int64(chunk.index)),
                .blob(chunk.ciphertext),
                .real(chunk.expiresAt.timeIntervalSince1970),
            ]
        )
    }

    public func insertAttachmentCopy(_ copy: LocalAttachmentCopy) throws {
        try database.execute(
            """
            INSERT INTO local_attachment_copies
                (message_id, target_account_id, device_uuid, routing_id, signal_device_id,
                 sync, file_id, chunk_count, plaintext_size, file_name, mime_type, file_key,
                 sha256, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(message_id, device_uuid) DO UPDATE SET
                target_account_id = excluded.target_account_id,
                routing_id = excluded.routing_id,
                signal_device_id = excluded.signal_device_id,
                sync = excluded.sync,
                file_id = excluded.file_id,
                chunk_count = excluded.chunk_count,
                plaintext_size = excluded.plaintext_size,
                file_name = excluded.file_name,
                mime_type = excluded.mime_type,
                file_key = excluded.file_key,
                sha256 = excluded.sha256,
                expires_at = excluded.expires_at
            """,
            [
                .text(copy.messageId),
                .text(copy.targetAccountId),
                .text(copy.deviceUuid),
                .text(copy.routingId),
                .integer(Int64(copy.signalDeviceId)),
                .integer(Int64(copy.sync ? 1 : 0)),
                .blob(copy.fileId),
                .integer(Int64(copy.chunkCount)),
                .integer(Int64(copy.plaintextSize)),
                copy.fileName.map(SQLCipherValue.text) ?? .null,
                copy.mimeType.map(SQLCipherValue.text) ?? .null,
                .blob(copy.fileKey),
                .blob(copy.sha256),
                .real(copy.expiresAt.timeIntervalSince1970),
            ]
        )
    }

    public func attachmentCopies(messageId: String) throws -> [LocalAttachmentCopy] {
        let rows = try database.query(
            """
            SELECT message_id, target_account_id, device_uuid, routing_id, signal_device_id,
                   sync, file_id, chunk_count, plaintext_size, file_name, mime_type, file_key,
                   sha256, expires_at
            FROM local_attachment_copies WHERE message_id = ? ORDER BY device_uuid ASC
            """,
            [.text(messageId)]
        )
        return rows.compactMap { row in
            guard let targetAccount = row["target_account_id"]?.textValue,
                  let deviceUuid = row["device_uuid"]?.textValue,
                  let routingId = row["routing_id"]?.textValue,
                  let signalDeviceId = row["signal_device_id"]?.intValue,
                  let sync = row["sync"]?.intValue,
                  let fileId = row["file_id"]?.blobValue,
                  let chunkCount = row["chunk_count"]?.intValue,
                  let plaintextSize = row["plaintext_size"]?.intValue,
                  let fileKey = row["file_key"]?.blobValue,
                  let sha256 = row["sha256"]?.blobValue,
                  let expiresAt = row["expires_at"]?.realValue else {
                return nil
            }
            return LocalAttachmentCopy(
                messageId: messageId,
                targetAccountId: targetAccount,
                deviceUuid: deviceUuid,
                routingId: routingId,
                signalDeviceId: Int(signalDeviceId),
                sync: sync != 0,
                fileId: fileId,
                chunkCount: Int(chunkCount),
                plaintextSize: Int(plaintextSize),
                fileName: row["file_name"]?.textValue,
                mimeType: row["mime_type"]?.textValue,
                fileKey: fileKey,
                sha256: sha256,
                expiresAt: Date(timeIntervalSince1970: expiresAt)
            )
        }
    }

    public func attachmentForMessage(_ messageId: String) throws -> LocalAttachment? {
        let rows = try database.query(
            """
            SELECT message_id, file_id, chunk_count, plaintext_size, file_name, mime_type,
                   file_key, owner_device, sha256, expires_at
            FROM local_attachments WHERE message_id = ?
            """,
            [.text(messageId)]
        )
        guard let row = rows.first,
              let fileId = row["file_id"]?.blobValue,
              let chunkCount = row["chunk_count"]?.intValue,
              let plaintextSize = row["plaintext_size"]?.intValue,
              let fileKey = row["file_key"]?.blobValue,
              let ownerDevice = row["owner_device"]?.textValue,
              let sha256 = row["sha256"]?.blobValue,
              let expiresAt = row["expires_at"]?.realValue else {
            return nil
        }
        return LocalAttachment(
            messageId: messageId,
            fileId: fileId,
            chunkCount: Int(chunkCount),
            plaintextSize: Int(plaintextSize),
            fileName: row["file_name"]?.textValue,
            mimeType: row["mime_type"]?.textValue,
            fileKey: fileKey,
            ownerDevice: ownerDevice,
            sha256: sha256,
            expiresAt: Date(timeIntervalSince1970: expiresAt)
        )
    }

    public func attachmentChunks(fileId: Data) throws -> [LocalAttachmentChunk] {
        let rows = try database.query(
            """
            SELECT file_id, idx, ciphertext, expires_at
            FROM local_attachment_chunks WHERE file_id = ? ORDER BY idx ASC
            """,
            [.blob(fileId)]
        )
        return rows.compactMap { row in
            guard let index = row["idx"]?.intValue,
                  let ciphertext = row["ciphertext"]?.blobValue,
                  let expires = row["expires_at"]?.realValue else {
                return nil
            }
            return LocalAttachmentChunk(
                fileId: fileId,
                index: Int(index),
                ciphertext: ciphertext,
                expiresAt: Date(timeIntervalSince1970: expires)
            )
        }
    }

    /// Explicit local-only deletion of one conversation's retained history.
    /// No relay or server request is made.
    @discardableResult
    public func deleteConversation(conversationID: String) throws -> Int {
        try database.execute("BEGIN IMMEDIATE")
        do {
            let countRows = try database.query(
                "SELECT count(*) AS count FROM local_messages WHERE conversation_id = ?",
                [.text(conversationID)]
            )
            let count = Int(countRows.first?["count"]?.intValue ?? 0)
            try database.execute(
                """
                DELETE FROM local_attachment_chunks
                WHERE file_id IN (
                    SELECT file_id FROM local_attachments
                    WHERE message_id IN (
                        SELECT id FROM local_messages WHERE conversation_id = ?
                    )
                ) OR file_id IN (
                    SELECT file_id FROM local_attachment_copies
                    WHERE message_id IN (
                        SELECT id FROM local_messages WHERE conversation_id = ?
                    )
                )
                """,
                [.text(conversationID), .text(conversationID)]
            )
            try database.execute(
                """
                DELETE FROM local_attachments
                WHERE message_id IN (
                    SELECT id FROM local_messages WHERE conversation_id = ?
                )
                """,
                [.text(conversationID)]
            )
            try database.execute(
                """
                DELETE FROM local_attachment_copies
                WHERE message_id IN (
                    SELECT id FROM local_messages WHERE conversation_id = ?
                )
                """,
                [.text(conversationID)]
            )
            try database.execute(
                "DELETE FROM local_messages WHERE conversation_id = ?",
                [.text(conversationID)]
            )
            try database.execute("COMMIT")
            return count
        } catch {
            try? database.execute("ROLLBACK")
            throw error
        }
    }

    /// Deletes expired rows and returns their ids for notification cleanup.
    @discardableResult
    public func purgeExpired(now: Date = Date()) throws -> [String] {
        try database.execute("BEGIN IMMEDIATE")
        do {
            let rows = try database.query(
                "SELECT id FROM local_messages WHERE expires_at <= ?",
                [.real(now.timeIntervalSince1970)]
            )
            let ids = rows.compactMap { $0["id"]?.textValue }
            if !ids.isEmpty {
                let cutoff = SQLCipherValue.real(now.timeIntervalSince1970)
                try database.execute(
                    """
                    DELETE FROM local_attachment_chunks
                    WHERE file_id IN (
                        SELECT file_id FROM local_attachments
                        WHERE message_id IN (
                            SELECT id FROM local_messages WHERE expires_at <= ?
                        )
                    )
                    """,
                    [cutoff]
                )
                try database.execute(
                    """
                    DELETE FROM local_attachment_copies
                    WHERE message_id IN (
                        SELECT id FROM local_messages WHERE expires_at <= ?
                    )
                    """,
                    [cutoff]
                )
                try database.execute(
                    """
                    DELETE FROM local_attachments
                    WHERE message_id IN (
                        SELECT id FROM local_messages WHERE expires_at <= ?
                    )
                    """,
                    [cutoff]
                )
                try database.execute(
                    "DELETE FROM local_messages WHERE expires_at <= ?",
                    [cutoff]
                )
            }
            try database.execute("COMMIT")
            return ids
        } catch {
            try? database.execute("ROLLBACK")
            throw error
        }
    }

    @discardableResult
    public func purgeAll() throws -> Int {
        let result = try database.query("SELECT count(*) AS count FROM local_messages")
        let count = Int(result.first?["count"]?.intValue ?? 0)
        try database.execute("DELETE FROM local_attachment_chunks")
        try database.execute("DELETE FROM local_attachment_copies")
        try database.execute("DELETE FROM local_attachments")
        try database.execute("DELETE FROM local_messages")
        return count
    }
}
