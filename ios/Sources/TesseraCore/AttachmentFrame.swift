import Foundation

public struct AttachmentChunkFrame: Sendable, Equatable {
    public let messageId: String
    public let fileId: Data
    public let fileName: String?
    public let mimeType: String?
    public let sha256: Data
    public let plaintextSize: Int
    public let chunkCount: Int
    public let chunkSize: Int
    public let recipientDevice: String
    public let fileKey: Data
    public let index: Int
    public let ciphertext: Data
    public let syncConversation: ChatPeer?

    public init(
        messageId: String,
        fileId: Data,
        fileName: String?,
        mimeType: String?,
        sha256: Data,
        plaintextSize: Int,
        chunkCount: Int,
        chunkSize: Int,
        recipientDevice: String,
        fileKey: Data,
        index: Int,
        ciphertext: Data,
        syncConversation: ChatPeer? = nil
    ) {
        self.messageId = messageId
        self.fileId = fileId
        self.fileName = fileName
        self.mimeType = mimeType
        self.sha256 = sha256
        self.plaintextSize = plaintextSize
        self.chunkCount = chunkCount
        self.chunkSize = chunkSize
        self.recipientDevice = recipientDevice
        self.fileKey = fileKey
        self.index = index
        self.ciphertext = ciphertext
        self.syncConversation = syncConversation
    }
}

/// Wire codec matching Android's AttachmentCodec. The manifest fields repeat
/// on every chunk so a receiver can persist/verify each independently.
public enum AttachmentCodec {
    public static let prefix = "__TESSERA_ATTACHMENT_V1__\n"
    public static let maxTransportBytes = 4 * 1024 * 1024
    public static let maxChunks = 16

    public static func encode(_ frame: AttachmentChunkFrame) throws -> String {
        try validate(frame)
        var json: [String: Any] = [
            "v": 1,
            "message_id": frame.messageId,
            "file_id": Base64URL.encode(frame.fileId),
            "file_name": frame.fileName ?? NSNull(),
            "mime_type": frame.mimeType ?? NSNull(),
            "sha256": Base64URL.encode(frame.sha256),
            "plaintext_size": frame.plaintextSize,
            "chunk_count": frame.chunkCount,
            "chunk_size": frame.chunkSize,
            "recipient_device": frame.recipientDevice,
            "file_key": Base64URL.encode(frame.fileKey),
            "index": frame.index,
            "ciphertext": Base64URL.encode(frame.ciphertext),
        ]
        if let sync = frame.syncConversation {
            json["sync_conversation"] = SyncCodec.peerToJson(sync)
        }
        let data = try JSONSerialization.data(withJSONObject: json, options: [.sortedKeys])
        return prefix + String(decoding: data, as: UTF8.self)
    }

    public static func decode(_ text: String) throws -> AttachmentChunkFrame? {
        guard text.hasPrefix(prefix) else { return nil }
        let body = String(text.dropFirst(prefix.count))
        guard let data = body.data(using: .utf8),
              let parsed = try? JSONSerialization.jsonObject(with: data),
              let json = parsed as? [String: Any],
              json["v"] as? Int == 1,
              let messageId = json["message_id"] as? String,
              let fileId = try? Base64URL.decode(json["file_id"] as? String ?? ""),
              let sha256 = try? Base64URL.decode(json["sha256"] as? String ?? ""),
              let fileKey = try? Base64URL.decode(json["file_key"] as? String ?? ""),
              let ciphertext = try? Base64URL.decode(json["ciphertext"] as? String ?? ""),
              let plaintextSize = (json["plaintext_size"] as? NSNumber)?.intValue,
              let chunkCount = (json["chunk_count"] as? NSNumber)?.intValue,
              let chunkSize = (json["chunk_size"] as? NSNumber)?.intValue,
              let index = (json["index"] as? NSNumber)?.intValue,
              let recipient = json["recipient_device"] as? String else {
            throw TesseraError.relay("invalid attachment frame")
        }
        var syncConversation: ChatPeer?
        if let sync = json["sync_conversation"] {
            guard let syncJSON = sync as? [String: Any] else {
                throw TesseraError.relay("invalid attachment sync conversation")
            }
            syncConversation = try SyncCodec.peerFromJson(syncJSON)
        }
        let frame = AttachmentChunkFrame(
            messageId: messageId,
            fileId: fileId,
            fileName: json["file_name"] as? String,
            mimeType: json["mime_type"] as? String,
            sha256: sha256,
            plaintextSize: plaintextSize,
            chunkCount: chunkCount,
            chunkSize: chunkSize,
            recipientDevice: recipient,
            fileKey: fileKey,
            index: index,
            ciphertext: ciphertext,
            syncConversation: syncConversation
        )
        try validate(frame)
        return frame
    }

    private static func validate(_ frame: AttachmentChunkFrame) throws {
        guard UUID(uuidString: frame.messageId) != nil,
              UUID(uuidString: frame.recipientDevice) != nil,
              frame.fileId.count == 16,
              frame.fileKey.count == 32,
              frame.sha256.count == 32,
              frame.plaintextSize > 0,
              frame.plaintextSize <= maxTransportBytes,
              frame.chunkCount >= 1,
              frame.chunkCount <= maxChunks,
              frame.chunkSize == AttachmentCipher.chunkSize,
              frame.index >= 0,
              frame.index < frame.chunkCount,
              frame.ciphertext.count >= 1 + AttachmentCipher.nonceBytes + 16,
              frame.ciphertext.count <= AttachmentCipher.chunkSize + 64,
              (frame.fileName?.count ?? 0) <= 255,
              (frame.mimeType?.count ?? 0) <= 127,
              !(frame.fileName?.contains("/") ?? false),
              !(frame.fileName?.contains("\\") ?? false),
              !(frame.fileName?.unicodeScalars.contains { $0.value < 0x20 } ?? false),
              !(frame.mimeType?.unicodeScalars.contains { $0.value < 0x20 } ?? false) else {
            throw TesseraError.relay("invalid attachment frame")
        }
    }
}
