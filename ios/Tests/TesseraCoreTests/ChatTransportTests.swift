import Foundation
import LibSignalClient
import XCTest
@testable import TesseraCore

final class InMemoryChatHistory: ChatHistory {
    private var messages: [String: LocalMessage] = [:]
    private(set) var attachments: [LocalAttachment] = []
    private(set) var chunks: [LocalAttachmentChunk] = []
    private(set) var copies: [LocalAttachmentCopy] = []

    func insert(_ message: LocalMessage) throws {
        messages[message.id] = message
    }

    func getMessage(id: String) throws -> LocalMessage? {
        messages[id]
    }

    func updateMessageStatus(id: String, status: String) throws {
        guard let existing = messages[id] else { return }
        messages[id] = LocalMessage(
            id: existing.id,
            conversationID: existing.conversationID,
            direction: existing.direction,
            body: existing.body,
            receivedAt: existing.receivedAt,
            policy: .init(),
            status: status
        )
    }

    func insertAttachment(_ attachment: LocalAttachment) throws {
        attachments.append(attachment)
    }

    func insertChunk(_ chunk: LocalAttachmentChunk) throws {
        chunks.append(chunk)
    }

    func insertAttachmentCopy(_ copy: LocalAttachmentCopy) throws {
        copies.append(copy)
    }

    func attachmentCopies(messageId: String) throws -> [LocalAttachmentCopy] {
        copies.filter { $0.messageId == messageId }
    }

    func attachmentChunks(fileId: Data) throws -> [LocalAttachmentChunk] {
        chunks.filter { $0.fileId == fileId }
    }

    func all() -> [LocalMessage] {
        Array(messages.values)
    }
}

final class FakePreKeyDirectory: PreKeyDirectory {
    var identities: [String: DeviceIdentityView] = [:]
    var bundles: [String: PreKeyBundleView] = [:]

    func getDeviceIdentity(_ deviceUuid: String) async throws -> DeviceIdentityView {
        guard let identity = identities[deviceUuid] else {
            throw TesseraError.relay("unknown device")
        }
        return identity
    }

    func getPreKeyBundle(_ deviceUuid: String) async throws -> PreKeyBundleView {
        guard let bundle = bundles[deviceUuid] else {
            throw TesseraError.relay("unknown bundle")
        }
        return bundle
    }

    func resolvePreKeyBundle(_ routingId: String) async throws -> ResolvedPreKeyBundleView {
        throw TesseraError.relay("not used")
    }

    func uploadPreKeys(
        deviceUuid: String,
        signedPreKeys: [DevicePublicPreKey],
        kyberPreKeys: [DevicePublicPreKey],
        oneTimePreKeys: [DevicePublicPreKey]
    ) async throws -> Int {
        0
    }
}

final class InMemoryRelay: RelayEnvelopeTransport {
    var items: [RelayEnvelope] = []

    func upload(
        id: String,
        recipientRoutingID: String,
        ciphertext: Data,
        ttlSeconds: Int
    ) async throws -> RelayUploadReceipt {
        let now = Date()
        items.append(
            RelayEnvelope(
                id: id,
                ciphertext: ciphertext,
                size: ciphertext.count,
                createdAt: now,
                expiresAt: now.addingTimeInterval(TimeInterval(ttlSeconds))
            )
        )
        return RelayUploadReceipt(
            envelopeID: id,
            createdAt: now,
            expiresAt: now.addingTimeInterval(TimeInterval(ttlSeconds))
        )
    }

    func pull(limit: Int) async throws -> [RelayEnvelope] {
        Array(items.prefix(limit))
    }

    func ack(envelopeID: String) async throws {
        items.removeAll { $0.id == envelopeID }
    }
}

final class ChatTransportTests: XCTestCase {
    private func store(_ account: String) throws -> (TesseraSignalStore, SignalSessionManager) {
        let store = try TesseraSignalStore(
            storage: InMemoryKeyValueStorage(),
            localAddress: ProtocolAddress(name: account, deviceId: 1)
        )
        return (store, SignalSessionManager(store: store))
    }

    private func view(_ bundle: PreKeyBundle) throws -> PreKeyBundleView {
        PreKeyBundleView(
            deviceId: Int(bundle.deviceId),
            registrationId: Int(bundle.registrationId),
            identityKey: Base64URL.encode(try bundle.identityKey.serialize()),
            signedPreKey: DevicePublicPreKey(
                id: Int(bundle.signedPreKeyId),
                publicKey: Base64URL.encode(try bundle.signedPreKeyPublic.serialize()),
                signature: Base64URL.encode(bundle.signedPreKeySignature)
            ),
            kyberPreKey: DevicePublicPreKey(
                id: Int(bundle.kyberPreKeyId),
                publicKey: Base64URL.encode(try bundle.kyberPreKeyPublic.serialize()),
                signature: Base64URL.encode(bundle.kyberPreKeySignature)
            ),
            oneTimePreKey: try bundle.preKeyPublic.map {
                DevicePublicPreKey(
                    id: Int(bundle.preKeyId ?? 0),
                    publicKey: Base64URL.encode($0.serialize())
                )
            }
        )
    }

    private func identity(
        account: String,
        device: String,
        routing: String,
        bundle: PreKeyBundle
    ) throws -> DeviceIdentityView {
        DeviceIdentityView(
            accountId: account,
            deviceUuid: device,
            routingId: routing,
            signalDeviceId: 1,
            identityKey: Base64URL.encode(try bundle.identityKey.serialize())
        )
    }

    func testSendsAndReceivesAttachment() async throws {
        let aliceAccount = UUID().uuidString
        let bobAccount = UUID().uuidString
        let aliceDevice = UUID().uuidString
        let bobDevice = UUID().uuidString
        let aliceRouting = "AAAAAAAAAAAAAAAAAAAAAA"
        let bobRouting = "BBBBBBBBBBBBBBBBBBBBBB"
        let (_, aliceSignal) = try store(aliceAccount)
        let (_, bobSignal) = try store(bobAccount)
        let bobBundle = try bobSignal.generatePreKeyBundle()
        let aliceBundle = try aliceSignal.generatePreKeyBundle()
        let bobBundleView = try view(bobBundle)
        let directory = FakePreKeyDirectory()
        directory.bundles[bobDevice] = bobBundleView
        directory.identities[bobDevice] = try identity(
            account: bobAccount,
            device: bobDevice,
            routing: bobRouting,
            bundle: bobBundle
        )
        directory.identities[aliceDevice] = try identity(
            account: aliceAccount,
            device: aliceDevice,
            routing: aliceRouting,
            bundle: aliceBundle
        )
        let relay = InMemoryRelay()
        let aliceHistory = InMemoryChatHistory()
        let bobHistory = InMemoryChatHistory()
        let alice = ChatTransport(
            directory: directory,
            relay: relay,
            history: aliceHistory,
            sessions: aliceSignal,
            localAccountId: aliceAccount,
            localDeviceId: 1,
            localDeviceUuid: aliceDevice,
            localRoutingId: aliceRouting
        )
        let bob = ChatTransport(
            directory: directory,
            relay: relay,
            history: bobHistory,
            sessions: bobSignal,
            localAccountId: bobAccount,
            localDeviceId: 1,
            localDeviceUuid: bobDevice,
            localRoutingId: bobRouting
        )
        let peer = ChatPeer(
            accountId: bobAccount,
            deviceUuid: bobDevice,
            signalDeviceId: 1,
            routingId: bobRouting,
            preKeyBundle: bobBundleView
        )
        let messageId = try await alice.sendAttachment(
            peer: peer,
            fileName: "a.txt",
            mimeType: "text/plain",
            plaintext: Data("secret".utf8)
        )
        XCTAssertEqual(aliceHistory.attachments.count, 1)
        XCTAssertEqual(aliceHistory.copies.count, 1)
        XCTAssertTrue(aliceHistory.copies[0].sync == false)
        XCTAssertEqual(aliceHistory.copies[0].fileId.count, 16)

        let result = try await bob.receive()
        XCTAssertTrue(result.failures.isEmpty)
        XCTAssertEqual(result.messages.count, 1)
        XCTAssertEqual(result.messages[0].id, messageId)
        XCTAssertEqual(bobHistory.attachments.count, 1)
        XCTAssertEqual(bobHistory.chunks.count, 1)
        let stored = bobHistory.attachments[0]
        let manifest = AttachmentManifest(
            fileId: stored.fileId,
            key: stored.fileKey,
            sha256: stored.sha256,
            plaintextSize: stored.plaintextSize,
            chunkCount: stored.chunkCount,
            recipientDevice: stored.ownerDevice,
            fileName: stored.fileName,
            mimeType: stored.mimeType
        )
        XCTAssertEqual(
            try AttachmentCipher.decrypt(
                EncryptedAttachment(manifest: manifest, chunks: [bobHistory.chunks[0].ciphertext]),
                recipientDevice: bobDevice
            ),
            Data("secret".utf8)
        )
    }

    func testReceivesAttachmentChunkAndPersistsMetadata() async throws {
        let aliceAccount = UUID().uuidString
        let bobAccount = UUID().uuidString
        let aliceDevice = UUID().uuidString
        let bobDevice = UUID().uuidString
        let aliceRouting = "AAAAAAAAAAAAAAAAAAAAAA"
        let bobRouting = "BBBBBBBBBBBBBBBBBBBBBB"
        let (_, aliceSignal) = try store(aliceAccount)
        let (_, bobSignal) = try store(bobAccount)
        let bobBundle = try bobSignal.generatePreKeyBundle()
        let aliceBundle = try aliceSignal.generatePreKeyBundle()
        let directory = FakePreKeyDirectory()
        directory.identities[bobDevice] = try identity(
            account: bobAccount,
            device: bobDevice,
            routing: bobRouting,
            bundle: bobBundle
        )
        directory.identities[aliceDevice] = try identity(
            account: aliceAccount,
            device: aliceDevice,
            routing: aliceRouting,
            bundle: aliceBundle
        )
        let relay = InMemoryRelay()
        let bobHistory = InMemoryChatHistory()
        let bob = ChatTransport(
            directory: directory,
            relay: relay,
            history: bobHistory,
            sessions: bobSignal,
            localAccountId: bobAccount,
            localDeviceId: 1,
            localDeviceUuid: bobDevice,
            localRoutingId: bobRouting
        )
        let bobAddress = try ProtocolAddress(name: bobAccount, deviceId: 1)
        try aliceSignal.processPreKeyBundle(bobBundle, from: bobAddress)
        let encrypted = try AttachmentCipher.encrypt(
            Data("secret".utf8),
            recipientDevice: bobDevice,
            fileID: Data(repeating: 3, count: 16)
        )
        let manifest = encrypted.manifest
        let messageId = UUID().uuidString
        let frame = AttachmentChunkFrame(
            messageId: messageId,
            fileId: manifest.fileId,
            fileName: "a.txt",
            mimeType: "text/plain",
            sha256: manifest.sha256,
            plaintextSize: manifest.plaintextSize,
            chunkCount: manifest.chunkCount,
            chunkSize: manifest.chunkSize,
            recipientDevice: bobDevice,
            fileKey: manifest.key,
            index: 0,
            ciphertext: encrypted.chunks[0]
        )
        let wire = try AttachmentCodec.encode(frame)
        let cipher = try aliceSignal.encrypt(Data(wire.utf8), for: bobAddress)
        let envelope = try EnvelopeCodec.encode(
            EnvelopeFrame(
                senderAccountId: aliceAccount,
                senderDeviceUuid: aliceDevice,
                senderSignalDeviceId: 1,
                senderRoutingId: aliceRouting,
                sentAt: Int64(Date().timeIntervalSince1970 * 1000),
                ciphertextType: cipher.type,
                ciphertext: cipher.data
            )
        )
        _ = try await relay.upload(
            id: UUID().uuidString,
            recipientRoutingID: bobRouting,
            ciphertext: envelope,
            ttlSeconds: 3600
        )

        let result = try await bob.receive()
        XCTAssertTrue(result.failures.isEmpty)
        XCTAssertEqual(result.messages.count, 1)
        XCTAssertEqual(result.messages[0].id, messageId)
        XCTAssertEqual(result.messages[0].body, Data("a.txt".utf8))
        XCTAssertEqual(bobHistory.attachments.count, 1)
        XCTAssertEqual(bobHistory.attachments[0].fileId, manifest.fileId)
        XCTAssertEqual(bobHistory.attachments[0].ownerDevice, bobDevice)
        XCTAssertEqual(bobHistory.chunks.count, 1)

        let stored = bobHistory.attachments[0]
        let storedManifest = AttachmentManifest(
            fileId: stored.fileId,
            key: stored.fileKey,
            sha256: stored.sha256,
            plaintextSize: stored.plaintextSize,
            chunkCount: stored.chunkCount,
            recipientDevice: stored.ownerDevice,
            fileName: stored.fileName,
            mimeType: stored.mimeType
        )
        XCTAssertEqual(
            try AttachmentCipher.decrypt(
                EncryptedAttachment(manifest: storedManifest, chunks: [bobHistory.chunks[0].ciphertext]),
                recipientDevice: bobDevice
            ),
            Data("secret".utf8)
        )
    }

    func testSendsAndReceivesTextWithSenderAuthentication() async throws {
        let aliceAccount = UUID().uuidString
        let bobAccount = UUID().uuidString
        let aliceDevice = UUID().uuidString
        let bobDevice = UUID().uuidString
        let aliceRouting = "AAAAAAAAAAAAAAAAAAAAAA"
        let bobRouting = "BBBBBBBBBBBBBBBBBBBBBB"

        let (_, aliceSignal) = try store(aliceAccount)
        let (_, bobSignal) = try store(bobAccount)
        let bobBundle = try bobSignal.generatePreKeyBundle()
        let aliceBundle = try aliceSignal.generatePreKeyBundle()
        let bobBundleView = try view(bobBundle)
        let directory = FakePreKeyDirectory()
        directory.bundles[bobDevice] = bobBundleView
        directory.identities[bobDevice] = try identity(
            account: bobAccount,
            device: bobDevice,
            routing: bobRouting,
            bundle: bobBundle
        )
        directory.identities[aliceDevice] = try identity(
            account: aliceAccount,
            device: aliceDevice,
            routing: aliceRouting,
            bundle: aliceBundle
        )
        let relay = InMemoryRelay()
        let aliceHistory = InMemoryChatHistory()
        let bobHistory = InMemoryChatHistory()
        let alice = ChatTransport(
            directory: directory,
            relay: relay,
            history: aliceHistory,
            sessions: aliceSignal,
            localAccountId: aliceAccount,
            localDeviceId: 1,
            localDeviceUuid: aliceDevice,
            localRoutingId: aliceRouting
        )
        let bob = ChatTransport(
            directory: directory,
            relay: relay,
            history: bobHistory,
            sessions: bobSignal,
            localAccountId: bobAccount,
            localDeviceId: 1,
            localDeviceUuid: bobDevice,
            localRoutingId: bobRouting
        )
        let peer = ChatPeer(
            accountId: bobAccount,
            deviceUuid: bobDevice,
            signalDeviceId: 1,
            routingId: bobRouting,
            preKeyBundle: bobBundleView
        )
        let messageId = try await alice.sendMessage(peer: peer, body: "hello")
        XCTAssertFalse(messageId.isEmpty)
        XCTAssertEqual(aliceHistory.all().first?.direction, .outgoing)

        let result = try await bob.receive()
        XCTAssertTrue(result.failures.isEmpty)
        XCTAssertEqual(result.messages.count, 1)
        XCTAssertEqual(
            String(decoding: result.messages[0].body, as: UTF8.self),
            "hello"
        )
        XCTAssertEqual(result.messages[0].conversationID, aliceAccount)
        XCTAssertEqual(result.messages[0].status, "delivered")
    }
}
