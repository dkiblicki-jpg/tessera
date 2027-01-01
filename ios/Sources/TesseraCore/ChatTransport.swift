import Foundation
import LibSignalClient

public struct ChatPeer: Equatable, Sendable {
    public let accountId: String
    public let deviceUuid: String
    public let signalDeviceId: Int
    public let routingId: String
    public let preKeyBundle: PreKeyBundleView?
    public let otherDevices: [ChatPeer]

    public init(
        accountId: String,
        deviceUuid: String,
        signalDeviceId: Int,
        routingId: String,
        preKeyBundle: PreKeyBundleView? = nil,
        otherDevices: [ChatPeer] = []
    ) {
        self.accountId = accountId
        self.deviceUuid = deviceUuid
        self.signalDeviceId = signalDeviceId
        self.routingId = routingId
        self.preKeyBundle = preKeyBundle
        self.otherDevices = otherDevices
    }
}

public struct ChatReceiveFailure: Sendable, Equatable {
    public let envelopeId: String
    public let reason: String
}

public struct ChatReceiveResult: Sendable, Equatable {
    public let messages: [LocalMessage]
    public let failures: [ChatReceiveFailure]
}

struct EnvelopeFrame {
    let senderAccountId: String
    let senderDeviceUuid: String
    let senderSignalDeviceId: Int
    let senderRoutingId: String
    let sentAt: Int64
    let ciphertextType: SignalCiphertextType
    let ciphertext: Data
}

enum EnvelopeCodec {
    static let version = 1
    static let kindMessage = "message"
    static let maxBytes = 1_048_576

    static func encode(_ frame: EnvelopeFrame) throws -> Data {
        try validate(frame)
        let json: [String: Any] = [
            "v": version,
            "kind": kindMessage,
            "from": [
                "account_id": frame.senderAccountId,
                "device_uuid": frame.senderDeviceUuid,
                "signal_device_id": frame.senderSignalDeviceId,
                "routing_id": frame.senderRoutingId,
            ],
            "sent_at": frame.sentAt,
            "signal": [
                "type": frame.ciphertextType == .whisper ? 2 : 3,
                "ciphertext": Base64URL.encode(frame.ciphertext),
            ],
        ]
        let data = try JSONSerialization.data(withJSONObject: json, options: [.sortedKeys])
        guard data.count <= maxBytes else {
            throw TesseraError.relay("envelope too large")
        }
        return data
    }

    static func decode(_ data: Data) throws -> EnvelopeFrame {
        guard !data.isEmpty, data.count <= maxBytes else {
            throw TesseraError.relay("invalid envelope size")
        }
        guard let parsed = try? JSONSerialization.jsonObject(with: data),
              let json = parsed as? [String: Any],
              json["v"] as? Int == version,
              json["kind"] as? String == kindMessage,
              let from = json["from"] as? [String: Any],
              let signal = json["signal"] as? [String: Any],
              let ciphertextText = signal["ciphertext"] as? String,
              let ciphertext = try? Base64URL.decode(ciphertextText),
              let type = signal["type"] as? Int,
              type == 2 || type == 3 else {
            throw TesseraError.relay("invalid envelope frame")
        }
        let frame = EnvelopeFrame(
            senderAccountId: from["account_id"] as? String ?? "",
            senderDeviceUuid: from["device_uuid"] as? String ?? "",
            senderSignalDeviceId: (from["signal_device_id"] as? NSNumber)?.intValue ?? -1,
            senderRoutingId: from["routing_id"] as? String ?? "",
            sentAt: (json["sent_at"] as? NSNumber)?.int64Value ?? -1,
            ciphertextType: type == 2 ? .whisper : .preKey,
            ciphertext: ciphertext
        )
        try validate(frame)
        return frame
    }

    private static func validate(_ frame: EnvelopeFrame) throws {
        guard UUID(uuidString: frame.senderAccountId) != nil,
              UUID(uuidString: frame.senderDeviceUuid) != nil,
              frame.senderRoutingId.range(of: "^[A-Za-z0-9_-]{22}$", options: .regularExpression) != nil,
              (1...127).contains(frame.senderSignalDeviceId),
              frame.sentAt > 0,
              !frame.ciphertext.isEmpty,
              frame.ciphertext.count <= maxBytes else {
            throw TesseraError.relay("invalid envelope metadata")
        }
    }
}

struct SyncFrame {
    let messageId: String
    let conversation: ChatPeer
    let body: String
    let sentAt: Int64
}

enum SyncCodec {
    static let prefix = "__TESSERA_SYNC_V1__\n"

    static func encode(_ frame: SyncFrame) throws -> String {
        guard !frame.messageId.isEmpty, !frame.body.isEmpty, frame.sentAt >= 0 else {
            throw TesseraError.invalidInput("invalid sync frame")
        }
        let json: [String: Any] = [
            "v": 1,
            "message_id": frame.messageId,
            "conversation": peerToJson(frame.conversation),
            "body": frame.body,
            "sent_at": frame.sentAt,
        ]
        let data = try JSONSerialization.data(withJSONObject: json, options: [.sortedKeys])
        return prefix + String(decoding: data, as: UTF8.self)
    }

    static func decode(_ body: String) throws -> SyncFrame? {
        guard body.hasPrefix(prefix) else { return nil }
        let text = String(body.dropFirst(prefix.count))
        guard let data = text.data(using: .utf8),
              let parsed = try? JSONSerialization.jsonObject(with: data),
              let json = parsed as? [String: Any],
              json["v"] as? Int == 1,
              let messageId = json["message_id"] as? String, !messageId.isEmpty,
              let conversation = json["conversation"] as? [String: Any],
              let bodyText = json["body"] as? String, !bodyText.isEmpty,
              let sentAt = (json["sent_at"] as? NSNumber)?.int64Value, sentAt >= 0 else {
            throw TesseraError.relay("invalid sync frame")
        }
        return SyncFrame(
            messageId: messageId,
            conversation: try peerFromJson(conversation),
            body: bodyText,
            sentAt: sentAt
        )
    }

    static func peerToJson(_ peer: ChatPeer) -> [String: Any] {
        [
            "account_id": peer.accountId,
            "device_uuid": peer.deviceUuid,
            "signal_device_id": peer.signalDeviceId,
            "routing_id": peer.routingId,
            "other_devices": peer.otherDevices.map { [
                "account_id": $0.accountId,
                "device_uuid": $0.deviceUuid,
                "signal_device_id": $0.signalDeviceId,
                "routing_id": $0.routingId,
            ] as [String: Any] },
        ]
    }

    static func peerFromJson(_ json: [String: Any]) throws -> ChatPeer {
        guard let account = json["account_id"] as? String,
              let device = json["device_uuid"] as? String,
              let signalId = (json["signal_device_id"] as? NSNumber)?.intValue,
              (1...127).contains(signalId),
              let routing = json["routing_id"] as? String else {
            throw TesseraError.relay("invalid sync peer")
        }
        let others = (json["other_devices"] as? [[String: Any]] ?? []).map { item -> ChatPeer in
            ChatPeer(
                accountId: item["account_id"] as? String ?? "",
                deviceUuid: item["device_uuid"] as? String ?? "",
                signalDeviceId: (item["signal_device_id"] as? NSNumber)?.intValue ?? 0,
                routingId: item["routing_id"] as? String ?? ""
            )
        }
        return ChatPeer(
            accountId: account,
            deviceUuid: device,
            signalDeviceId: signalId,
            routingId: routing,
            otherDevices: others
        )
    }
}

struct ReceiptFrame {
    let messageId: String
    let state: String
}

enum ReceiptCodec {
    static let prefix = "__TESSERA_RECEIPT_V1__\n"

    static func encode(_ frame: ReceiptFrame) throws -> String {
        guard UUID(uuidString: frame.messageId) != nil,
              frame.state == "delivered" || frame.state == "read" else {
            throw TesseraError.invalidInput("invalid receipt frame")
        }
        let json: [String: Any] = [
            "v": 1,
            "message_id": frame.messageId,
            "state": frame.state,
        ]
        let data = try JSONSerialization.data(withJSONObject: json, options: [.sortedKeys])
        return prefix + String(decoding: data, as: UTF8.self)
    }

    static func decode(_ body: String) throws -> ReceiptFrame? {
        guard body.hasPrefix(prefix) else { return nil }
        let text = String(body.dropFirst(prefix.count))
        guard let data = text.data(using: .utf8),
              let parsed = try? JSONSerialization.jsonObject(with: data),
              let json = parsed as? [String: Any],
              json["v"] as? Int == 1,
              let messageId = json["message_id"] as? String,
              UUID(uuidString: messageId) != nil,
              let state = json["state"] as? String,
              state == "delivered" || state == "read" else {
            throw TesseraError.relay("invalid receipt frame")
        }
        return ReceiptFrame(messageId: messageId, state: state)
    }
}

/// 1:1 text transport over libsignal + opaque relay. It supports recipient
/// device fan-out, self-device sync and delivery/read receipts. Attachments
/// are intentionally rejected until the iOS attachment transport exists.
public final class ChatTransport {
    private let directory: any PreKeyDirectory
    private let relay: any RelayEnvelopeTransport
    private let history: any ChatHistory
    private let sessions: SignalSessionManager
    public let localAccountId: String
    public let localDeviceId: Int
    public let localDeviceUuid: String
    public let localRoutingId: String
    private let ownDevices: () async throws -> [DeviceView]
    private let isBlocked: (String) -> Bool
    private let clock: () -> Date

    public init(
        directory: any PreKeyDirectory,
        relay: any RelayEnvelopeTransport,
        history: any ChatHistory,
        sessions: SignalSessionManager,
        localAccountId: String,
        localDeviceId: Int,
        localDeviceUuid: String,
        localRoutingId: String,
        ownDevices: @escaping () async throws -> [DeviceView] = { [] },
        isBlocked: @escaping (String) -> Bool = { _ in false },
        clock: @escaping () -> Date = Date.init
    ) {
        self.directory = directory
        self.relay = relay
        self.history = history
        self.sessions = sessions
        self.localAccountId = localAccountId
        self.localDeviceId = localDeviceId
        self.localDeviceUuid = localDeviceUuid
        self.localRoutingId = localRoutingId
        self.ownDevices = ownDevices
        self.isBlocked = isBlocked
        self.clock = clock
    }

    public func resolveContact(routingId: String) async throws -> ChatPeer {
        let resolved = try await directory.resolvePreKeyBundle(routingId)
        return ChatPeer(
            accountId: resolved.accountId,
            deviceUuid: resolved.deviceUuid,
            signalDeviceId: resolved.bundle.deviceId,
            routingId: resolved.routingId,
            preKeyBundle: resolved.bundle,
            otherDevices: resolved.devices
                .filter { $0.deviceUuid != resolved.deviceUuid }
                .map {
                    ChatPeer(
                        accountId: resolved.accountId,
                        deviceUuid: $0.deviceUuid,
                        signalDeviceId: $0.signalDeviceId,
                        routingId: $0.routingId
                    )
                }
        )
    }

    public func sendMessage(peer: ChatPeer, body: String) async throws -> String {
        guard !body.isEmpty else {
            throw TesseraError.invalidInput("message body is empty")
        }
        let sentAt = Int64(clock().timeIntervalSince1970 * 1000)
        var primaryId: String?
        for target in [peer] + peer.otherDevices {
            let id = try await uploadSignal(target, body: body, sentAt: sentAt)
            if primaryId == nil { primaryId = id }
        }
        guard let localId = primaryId else {
            throw TesseraError.relay("no recipient device")
        }
        for device in try await ownDevices() where device.id != localDeviceUuid {
            let target = ChatPeer(
                accountId: localAccountId,
                deviceUuid: device.id,
                signalDeviceId: device.signalDeviceId,
                routingId: device.routingId
            )
            let sync = try SyncCodec.encode(
                SyncFrame(
                    messageId: localId,
                    conversation: peer,
                    body: body,
                    sentAt: sentAt
                )
            )
            _ = try await uploadSignal(target, body: sync, sentAt: sentAt)
        }
        try history.insert(
            LocalMessage(
                id: localId,
                conversationID: peer.accountId,
                direction: .outgoing,
                body: Data(body.utf8),
                receivedAt: clock(),
                status: "sent"
            )
        )
        return localId
    }

    public func sendReceipt(
        peer: ChatPeer,
        messageId: String,
        state: String
    ) async throws {
        let receipt = try ReceiptCodec.encode(
            ReceiptFrame(messageId: messageId, state: state)
        )
        let sentAt = Int64(clock().timeIntervalSince1970 * 1000)
        for target in [peer] + peer.otherDevices {
            _ = try await uploadSignal(target, body: receipt, sentAt: sentAt)
        }
        try history.updateMessageStatus(id: messageId, status: state)
    }

    public func sendAttachment(
        peer: ChatPeer,
        fileName: String?,
        mimeType: String?,
        plaintext: Data
    ) async throws -> String {
        guard !plaintext.isEmpty,
              plaintext.count <= AttachmentCodec.maxTransportBytes else {
            throw TesseraError.invalidInput("attachment is empty or too large")
        }
        let messageId = UUID().uuidString
        let sentAt = Int64(clock().timeIntervalSince1970 * 1000)
        let expiresAt = clock().addingTimeInterval(RetentionPolicy.sevenDays)

        var plans: [(target: ChatPeer, sync: ChatPeer?)] = []
        var seen = Set<String>()
        for target in [peer] + peer.otherDevices {
            if !seen.insert(target.deviceUuid).inserted { continue }
            plans.append((target, nil))
        }
        for device in try await ownDevices() where device.id != localDeviceUuid {
            guard !seen.contains(device.id) else { continue }
            seen.insert(device.id)
            plans.append((
                ChatPeer(
                    accountId: localAccountId,
                    deviceUuid: device.id,
                    signalDeviceId: device.signalDeviceId,
                    routingId: device.routingId
                ),
                peer
            ))
        }
        guard !plans.isEmpty else {
            throw TesseraError.relay("no recipient device")
        }

        var encryptedCopies: [(target: ChatPeer, sync: ChatPeer?, encrypted: EncryptedAttachment)] = []
        for plan in plans {
            try await ensureSessionForTarget(plan.target)
            let encrypted = try AttachmentCipher.encrypt(
                plaintext,
                recipientDevice: plan.target.deviceUuid,
                fileID: AttachmentCipher.randomBytes(AttachmentCipher.fileIdBytes),
                fileName: fileName,
                mimeType: mimeType
            )
            encryptedCopies.append((plan.target, plan.sync, encrypted))
        }
        let totalChunks = encryptedCopies.reduce(0) { $0 + $1.encrypted.chunks.count }
        guard totalChunks <= 60 else {
            throw TesseraError.invalidInput("attachment fan-out exceeds upload cap")
        }

        try history.insert(
            LocalMessage(
                id: messageId,
                conversationID: peer.accountId,
                direction: .outgoing,
                body: Data((fileName ?? "Attachment").utf8),
                receivedAt: clock(),
                status: "sending"
            )
        )
        let primary = encryptedCopies[0]
        try history.insertAttachment(
            LocalAttachment(
                messageId: messageId,
                fileId: primary.encrypted.manifest.fileId,
                chunkCount: primary.encrypted.manifest.chunkCount,
                plaintextSize: primary.encrypted.manifest.plaintextSize,
                fileName: primary.encrypted.manifest.fileName,
                mimeType: primary.encrypted.manifest.mimeType,
                fileKey: primary.encrypted.manifest.key,
                ownerDevice: primary.target.deviceUuid,
                sha256: primary.encrypted.manifest.sha256,
                expiresAt: expiresAt
            )
        )
        for copy in encryptedCopies {
            try history.insertAttachmentCopy(
                LocalAttachmentCopy(
                    messageId: messageId,
                    targetAccountId: copy.target.accountId,
                    deviceUuid: copy.target.deviceUuid,
                    routingId: copy.target.routingId,
                    signalDeviceId: copy.target.signalDeviceId,
                    sync: copy.sync != nil,
                    fileId: copy.encrypted.manifest.fileId,
                    chunkCount: copy.encrypted.manifest.chunkCount,
                    plaintextSize: copy.encrypted.manifest.plaintextSize,
                    fileName: copy.encrypted.manifest.fileName,
                    mimeType: copy.encrypted.manifest.mimeType,
                    fileKey: copy.encrypted.manifest.key,
                    sha256: copy.encrypted.manifest.sha256,
                    expiresAt: expiresAt
                )
            )
            for (index, chunk) in copy.encrypted.chunks.enumerated() {
                try history.insertChunk(
                    LocalAttachmentChunk(
                        fileId: copy.encrypted.manifest.fileId,
                        index: index,
                        ciphertext: chunk,
                        expiresAt: expiresAt
                    )
                )
            }
        }
        for copy in encryptedCopies {
            let manifest = copy.encrypted.manifest
            for (index, chunk) in copy.encrypted.chunks.enumerated() {
                let frame = AttachmentChunkFrame(
                    messageId: messageId,
                    fileId: manifest.fileId,
                    fileName: manifest.fileName,
                    mimeType: manifest.mimeType,
                    sha256: manifest.sha256,
                    plaintextSize: manifest.plaintextSize,
                    chunkCount: manifest.chunkCount,
                    chunkSize: manifest.chunkSize,
                    recipientDevice: copy.target.deviceUuid,
                    fileKey: manifest.key,
                    index: index,
                    ciphertext: chunk,
                    syncConversation: copy.sync
                )
                _ = try await uploadSignal(
                    copy.target,
                    body: try AttachmentCodec.encode(frame),
                    sentAt: sentAt
                )
            }
        }
        try history.updateMessageStatus(id: messageId, status: "sent")
        return messageId
    }

    public func retryAttachment(peer: ChatPeer, messageId: String) async throws -> String {
        let copies = try history.attachmentCopies(messageId: messageId)
        guard !copies.isEmpty else {
            throw TesseraError.invalidInput("attachment copies not found")
        }
        let sentAt = Int64(clock().timeIntervalSince1970 * 1000)
        for copy in copies {
            let chunks = try history.attachmentChunks(fileId: copy.fileId)
            guard chunks.count == copy.chunkCount else {
                throw TesseraError.invalidInput("attachment chunks missing")
            }
            let target = ChatPeer(
                accountId: copy.targetAccountId,
                deviceUuid: copy.deviceUuid,
                signalDeviceId: copy.signalDeviceId,
                routingId: copy.routingId
            )
            for chunk in chunks {
                let frame = AttachmentChunkFrame(
                    messageId: messageId,
                    fileId: copy.fileId,
                    fileName: copy.fileName,
                    mimeType: copy.mimeType,
                    sha256: copy.sha256,
                    plaintextSize: copy.plaintextSize,
                    chunkCount: copy.chunkCount,
                    chunkSize: AttachmentCipher.chunkSize,
                    recipientDevice: copy.deviceUuid,
                    fileKey: copy.fileKey,
                    index: chunk.index,
                    ciphertext: chunk.ciphertext,
                    syncConversation: copy.sync ? peer : nil
                )
                _ = try await uploadSignal(
                    target,
                    body: try AttachmentCodec.encode(frame),
                    sentAt: sentAt
                )
            }
        }
        try history.updateMessageStatus(id: messageId, status: "sent")
        return messageId
    }

    public func replenishPreKeys(deviceUuid: String, count: Int = 8) async throws -> Int {
        guard count > 0 else { return 0 }
        var signed: DevicePublicPreKey?
        var kyber: DevicePublicPreKey?
        var oneTime: [DevicePublicPreKey] = []
        for _ in 0..<count {
            let bundle = try sessions.generatePreKeyBundle()
            signed = DevicePublicPreKey(
                id: Int(bundle.signedPreKeyId),
                publicKey: Base64URL.encode(try bundle.signedPreKeyPublic.serialize()),
                signature: Base64URL.encode(bundle.signedPreKeySignature)
            )
            kyber = DevicePublicPreKey(
                id: Int(bundle.kyberPreKeyId),
                publicKey: Base64URL.encode(try bundle.kyberPreKeyPublic.serialize()),
                signature: Base64URL.encode(bundle.kyberPreKeySignature)
            )
            if let prekey = bundle.preKeyPublic, let id = bundle.preKeyId {
                oneTime.append(
                    DevicePublicPreKey(
                        id: Int(id),
                        publicKey: Base64URL.encode(prekey.serialize())
                    )
                )
            }
        }
        return try await directory.uploadPreKeys(
            deviceUuid: deviceUuid,
            signedPreKeys: signed.map { [$0] } ?? [],
            kyberPreKeys: kyber.map { [$0] } ?? [],
            oneTimePreKeys: oneTime
        )
    }

    public func receive(limit: Int = 50) async throws -> ChatReceiveResult {
        var messages: [LocalMessage] = []
        var failures: [ChatReceiveFailure] = []
        var identityCache: [String: DeviceIdentityView] = [:]
        for envelope in try await relay.pull(limit: limit) {
            do {
                let frame = try EnvelopeCodec.decode(envelope.ciphertext)
                let identity: DeviceIdentityView
                if let cached = identityCache[frame.senderDeviceUuid] {
                    identity = cached
                } else {
                    identity = try await directory.getDeviceIdentity(frame.senderDeviceUuid)
                    identityCache[frame.senderDeviceUuid] = identity
                }
                guard identity.accountId == frame.senderAccountId,
                      identity.deviceUuid == frame.senderDeviceUuid,
                      identity.signalDeviceId == frame.senderSignalDeviceId,
                      identity.routingId == frame.senderRoutingId else {
                    throw TesseraError.relay("sender header mismatch")
                }
                if identity.accountId != localAccountId && isBlocked(identity.accountId) {
                    // Local block: ack without decrypting or persisting.
                    try await relay.ack(envelopeID: envelope.id)
                    continue
                }
                let remote = try ProtocolAddress(
                    name: identity.accountId,
                    deviceId: UInt32(identity.signalDeviceId)
                )
                let plaintext = try sessions.decrypt(
                    SignalCiphertext(
                        type: frame.ciphertextType,
                        data: frame.ciphertext
                    ),
                    from: remote
                )
                guard let stored = try sessions.storedIdentityKey(for: remote),
                      Base64URL.encode(stored) == identity.identityKey else {
                    throw TesseraError.relay("Signal identity mismatch")
                }
                let body = String(decoding: plaintext, as: UTF8.self)
                if identity.accountId == localAccountId &&
                    identity.deviceUuid != localDeviceUuid {
                    if let sync = try SyncCodec.decode(body) {
                        let message = LocalMessage(
                            id: sync.messageId,
                            conversationID: sync.conversation.accountId,
                            direction: .outgoing,
                            body: Data(sync.body.utf8),
                            receivedAt: clock(),
                            status: "sent"
                        )
                        try history.insert(message)
                        try await relay.ack(envelopeID: envelope.id)
                        messages.append(message)
                        continue
                    }
                }
                if let receipt = try ReceiptCodec.decode(body) {
                    if let local = try history.getMessage(id: receipt.messageId),
                       local.direction == .outgoing,
                       local.conversationID == identity.accountId {
                        let next: String?
                        if receipt.state == "read" {
                            next = "read"
                        } else if local.status == "read" {
                            next = nil
                        } else {
                            next = "delivered"
                        }
                        if let next {
                            try history.updateMessageStatus(id: local.id, status: next)
                        }
                    }
                    try await relay.ack(envelopeID: envelope.id)
                    continue
                }
                if let attachment = try AttachmentCodec.decode(body) {
                    guard attachment.recipientDevice == localDeviceUuid else {
                        throw TesseraError.relay("attachment recipient mismatch")
                    }
                    let conversationID: String
                    let direction: MessageDirection
                    if let sync = attachment.syncConversation {
                        guard identity.accountId == localAccountId,
                              identity.deviceUuid != localDeviceUuid else {
                            throw TesseraError.relay("attachment sync sender mismatch")
                        }
                        conversationID = sync.accountId
                        direction = .outgoing
                    } else {
                        conversationID = identity.accountId
                        direction = .incoming
                    }
                    let now = clock()
                    let expiresAt = now.addingTimeInterval(RetentionPolicy.sevenDays)
                    let message = LocalMessage(
                        id: attachment.messageId,
                        conversationID: conversationID,
                        direction: direction,
                        body: Data((attachment.fileName ?? "Attachment").utf8),
                        receivedAt: now,
                        status: direction == .incoming ? "delivered" : "sent"
                    )
                    try history.insert(message)
                    try history.insertAttachment(
                        LocalAttachment(
                            messageId: attachment.messageId,
                            fileId: attachment.fileId,
                            chunkCount: attachment.chunkCount,
                            plaintextSize: attachment.plaintextSize,
                            fileName: attachment.fileName,
                            mimeType: attachment.mimeType,
                            fileKey: attachment.fileKey,
                            ownerDevice: localDeviceUuid,
                            sha256: attachment.sha256,
                            expiresAt: expiresAt
                        )
                    )
                    try history.insertChunk(
                        LocalAttachmentChunk(
                            fileId: attachment.fileId,
                            index: attachment.index,
                            ciphertext: attachment.ciphertext,
                            expiresAt: expiresAt
                        )
                    )
                    try await relay.ack(envelopeID: envelope.id)
                    messages.append(message)
                    continue
                }
                let message = LocalMessage(
                    id: envelope.id,
                    conversationID: identity.accountId,
                    direction: .incoming,
                    body: Data(body.utf8),
                    receivedAt: clock(),
                    status: "delivered"
                )
                try history.insert(message)
                try await relay.ack(envelopeID: envelope.id)
                messages.append(message)
            } catch {
                failures.append(
                    ChatReceiveFailure(
                        envelopeId: envelope.id,
                        reason: "receive_failed"
                    )
                )
            }
        }
        return ChatReceiveResult(messages: messages, failures: failures)
    }

    private func uploadSignal(
        _ target: ChatPeer,
        body: String,
        sentAt: Int64
    ) async throws -> String {
        let remote = try ProtocolAddress(
            name: target.accountId,
            deviceId: UInt32(target.signalDeviceId)
        )
        try await ensureSession(target, remote: remote)
        let ciphertext = try sessions.encrypt(Data(body.utf8), for: remote)
        let frame = EnvelopeFrame(
            senderAccountId: localAccountId,
            senderDeviceUuid: localDeviceUuid,
            senderSignalDeviceId: localDeviceId,
            senderRoutingId: localRoutingId,
            sentAt: sentAt,
            ciphertextType: ciphertext.type,
            ciphertext: ciphertext.data
        )
        let envelope = try EnvelopeCodec.encode(frame)
        let receipt = try await relay.upload(
            id: UUID().uuidString,
            recipientRoutingID: target.routingId,
            ciphertext: envelope,
            ttlSeconds: 7 * 24 * 60 * 60
        )
        return receipt.envelopeID
    }

    private func ensureSessionForTarget(_ target: ChatPeer) async throws {
        let remote = try ProtocolAddress(
            name: target.accountId,
            deviceId: UInt32(target.signalDeviceId)
        )
        try await ensureSession(target, remote: remote)
    }

    private func ensureSession(
        _ target: ChatPeer,
        remote: ProtocolAddress
    ) async throws {
        if try sessions.hasSession(for: remote) { return }
        let view: PreKeyBundleView
        if let cached = target.preKeyBundle {
            view = cached
        } else {
            view = try await directory.getPreKeyBundle(target.deviceUuid)
        }
        let bundle = try makePreKeyBundle(view)
        try sessions.processPreKeyBundle(bundle, from: remote)
    }

    private func makePreKeyBundle(_ view: PreKeyBundleView) throws -> PreKeyBundle {
        let identity = try IdentityKey(bytes: try Base64URL.decode(view.identityKey))
        let signed = try PublicKey(try Base64URL.decode(view.signedPreKey.publicKey))
        guard let signedSignature = view.signedPreKey.signature else {
            throw TesseraError.relay("missing signed prekey signature")
        }
        let kyber = try KEMPublicKey(try Base64URL.decode(view.kyberPreKey.publicKey))
        guard let kyberSignature = view.kyberPreKey.signature else {
            throw TesseraError.relay("missing kyber prekey signature")
        }
        let oneTime = try view.oneTimePreKey.map { prekey -> (UInt32, PublicKey) in
            (
                UInt32(prekey.id),
                try PublicKey(try Base64URL.decode(prekey.publicKey))
            )
        }
        let registrationId = UInt32(view.registrationId)
        let deviceId = UInt32(view.deviceId)
        let signedPrekeyId = UInt32(view.signedPreKey.id)
        let signedPrekeySignature = try Base64URL.decode(signedSignature)
        let kyberPrekeyId = UInt32(view.kyberPreKey.id)
        let kyberPrekeySignature = try Base64URL.decode(kyberSignature)
        if let oneTime {
            return try PreKeyBundle(
                registrationId: registrationId,
                deviceId: deviceId,
                prekeyId: oneTime.0,
                prekey: oneTime.1,
                signedPrekeyId: signedPrekeyId,
                signedPrekey: signed,
                signedPrekeySignature: signedPrekeySignature,
                identity: identity,
                kyberPrekeyId: kyberPrekeyId,
                kyberPrekey: kyber,
                kyberPrekeySignature: kyberPrekeySignature
            )
        }
        return try PreKeyBundle(
            registrationId: registrationId,
            deviceId: deviceId,
            signedPrekeyId: signedPrekeyId,
            signedPrekey: signed,
            signedPrekeySignature: signedPrekeySignature,
            identity: identity,
            kyberPrekeyId: kyberPrekeyId,
            kyberPrekey: kyber,
            kyberPrekeySignature: kyberPrekeySignature
        )
    }
}
