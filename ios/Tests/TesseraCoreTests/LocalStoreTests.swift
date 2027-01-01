import Foundation
import LibSignalClient
import XCTest
@testable import TesseraCore

final class LocalStoreTests: XCTestCase {
    private var path: String!
    private var database: SQLCipherDatabase!

    override func setUpWithError() throws {
        path = FileManager.default.temporaryDirectory
            .appendingPathComponent("tessera-local-\(UUID().uuidString).sqlite")
            .path
        database = try SQLCipherDatabase(path: path, key: Data(repeating: 9, count: 32))
    }

    override func tearDown() {
        database = nil
        try? FileManager.default.removeItem(atPath: path)
    }

    func testLocalContactsUpsertListAndRemove() throws {
        let contacts = try LocalContacts(database: database)
        let other = ChatPeer(
            accountId: "other-account",
            deviceUuid: "other-device",
            signalDeviceId: 2,
            routingId: "BBBBBBBBBBBBBBBBBBBBBB"
        )
        let peer = ChatPeer(
            accountId: "account-1",
            deviceUuid: "device-1",
            signalDeviceId: 1,
            routingId: "AAAAAAAAAAAAAAAAAAAAAA",
            otherDevices: [other]
        )
        try contacts.upsert(peer: peer, displayName: "  Alice  ")
        let listed = try contacts.list()
        XCTAssertEqual(listed.count, 1)
        XCTAssertEqual(listed[0].displayName, "Alice")
        XCTAssertEqual(listed[0].otherDevices, [other])
        XCTAssertEqual(listed[0].toPeer().accountId, "account-1")

        try contacts.upsert(peer: peer, displayName: nil)
        XCTAssertEqual(try contacts.get(accountId: "account-1")?.displayName, "Alice")
        try contacts.remove(accountId: "account-1")
        XCTAssertTrue(try contacts.list().isEmpty)
    }

    func testConversationSummaryUsesLatestNonexpiredMessage() throws {
        let history = try LocalHistory(database: database)
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        try history.insert(
            LocalMessage(
                id: "m1",
                conversationID: "account-1",
                direction: .incoming,
                body: Data("one".utf8),
                receivedAt: now,
                policy: .init(),
                status: "delivered"
            )
        )
        try history.insert(
            LocalMessage(
                id: "m2",
                conversationID: "account-1",
                direction: .outgoing,
                body: Data("two".utf8),
                receivedAt: now.addingTimeInterval(60),
                policy: .init(),
                status: "sent"
            )
        )
        try history.insert(
            LocalMessage(
                id: "m3",
                conversationID: "account-2",
                direction: .incoming,
                body: Data("other".utf8),
                receivedAt: now.addingTimeInterval(30),
                policy: .init(),
                status: "delivered"
            )
        )
        let conversations = try history.conversations(now: now)
        XCTAssertEqual(conversations.count, 2)
        XCTAssertEqual(conversations[0].conversationID, "account-1")
        XCTAssertEqual(conversations[0].lastMessageID, "m2")
        XCTAssertEqual(conversations[0].lastBody, Data("two".utf8))
        XCTAssertEqual(conversations[1].conversationID, "account-2")
        XCTAssertEqual(conversations[1].lastMessageID, "m3")
    }

    func testPurgeAllAndRemoveAllWipeLocalState() throws {
        let history = try LocalHistory(database: database)
        let contacts = try LocalContacts(database: database)
        let now = Date()
        let fileId = Data(repeating: 4, count: 16)
        let message = LocalMessage(
            id: "m1",
            conversationID: "account-1",
            direction: .outgoing,
            body: Data("file.txt".utf8),
            receivedAt: now,
            policy: .init(),
            status: "sent"
        )
        try history.insert(message)
        try history.insertAttachment(
            LocalAttachment(
                messageId: "m1",
                fileId: fileId,
                chunkCount: 1,
                plaintextSize: 5,
                fileName: "file.txt",
                mimeType: "text/plain",
                fileKey: Data(repeating: 5, count: 32),
                ownerDevice: "device-1",
                sha256: Data(repeating: 6, count: 32),
                expiresAt: now.addingTimeInterval(60)
            )
        )
        try history.insertChunk(
            LocalAttachmentChunk(
                fileId: fileId,
                index: 0,
                ciphertext: Data(repeating: 7, count: 16),
                expiresAt: now.addingTimeInterval(60)
            )
        )
        try history.insertAttachmentCopy(
            LocalAttachmentCopy(
                messageId: "m1",
                targetAccountId: "account-2",
                deviceUuid: "device-2",
                routingId: "BBBBBBBBBBBBBBBBBBBBBB",
                signalDeviceId: 1,
                sync: false,
                fileId: fileId,
                chunkCount: 1,
                plaintextSize: 5,
                fileName: "file.txt",
                mimeType: "text/plain",
                fileKey: Data(repeating: 5, count: 32),
                sha256: Data(repeating: 6, count: 32),
                expiresAt: now.addingTimeInterval(60)
            )
        )
        let peer = ChatPeer(
            accountId: "account-1",
            deviceUuid: "device-1",
            signalDeviceId: 1,
            routingId: "AAAAAAAAAAAAAAAAAAAAAA"
        )
        try contacts.upsert(peer: peer, displayName: "Alice")

        XCTAssertEqual(try history.purgeAll(), 1)
        XCTAssertTrue(try history.messages(conversationID: "account-1").isEmpty)
        XCTAssertNil(try history.attachmentForMessage("m1"))
        XCTAssertTrue(try history.attachmentChunks(fileId: fileId).isEmpty)
        XCTAssertTrue(try history.attachmentCopies(messageId: "m1").isEmpty)

        try contacts.removeAll()
        XCTAssertTrue(try contacts.list().isEmpty)

        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("tessera-blobs-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = try LocalAttachmentStore(root: root)
        try store.write(Data([1, 2, 3]), category: .attachment, id: "blob-1")
        XCTAssertNotNil(try store.read(category: .attachment, id: "blob-1"))
        try store.removeAll()
        XCTAssertNil(try store.read(category: .attachment, id: "blob-1"))
    }

    func testSafetyNumberVerificationPersistsAcrossUpsert() throws {
        let contacts = try LocalContacts(database: database)
        let peer = ChatPeer(
            accountId: "account-1",
            deviceUuid: "device-1",
            signalDeviceId: 1,
            routingId: "AAAAAAAAAAAAAAAAAAAAAA"
        )
        try contacts.upsert(peer: peer, displayName: "Alice")
        let verifiedAt = Date(timeIntervalSince1970: 1_700_000_000)
        try contacts.markSafetyNumberVerified(
            accountId: "account-1",
            safetyNumber: "12345 67890",
            at: verifiedAt
        )
        let saved = try contacts.get(accountId: "account-1")
        XCTAssertEqual(saved?.verifiedSafetyNumber, "12345 67890")
        XCTAssertEqual(saved?.verifiedAt, verifiedAt)

        try contacts.upsert(peer: peer, displayName: "Alice")
        XCTAssertEqual(
            try contacts.get(accountId: "account-1")?.verifiedSafetyNumber,
            "12345 67890"
        )
    }

    func testLocalBlockPersistsAndIsClearedWithContactRemoval() throws {
        let contacts = try LocalContacts(database: database)
        let peer = ChatPeer(
            accountId: "account-1",
            deviceUuid: "device-1",
            signalDeviceId: 1,
            routingId: "AAAAAAAAAAAAAAAAAAAAAA"
        )
        try contacts.upsert(peer: peer, displayName: "Alice")
        try contacts.block(accountId: "account-1")
        XCTAssertTrue(try contacts.isBlocked(accountId: "account-1"))
        XCTAssertEqual(try contacts.blockedAccountIDs(), Set(["account-1"]))

        try contacts.unblock(accountId: "account-1")
        XCTAssertFalse(try contacts.isBlocked(accountId: "account-1"))
        XCTAssertTrue(try contacts.blockedAccountIDs().isEmpty)

        try contacts.block(accountId: "account-1")
        try contacts.remove(accountId: "account-1")
        XCTAssertFalse(try contacts.isBlocked(accountId: "account-1"))
    }

    func testDeleteConversationRemovesOnlyThatConversation() throws {
        let history = try LocalHistory(database: database)
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let fileId = Data(repeating: 4, count: 16)
        try history.insert(
            LocalMessage(
                id: "m1",
                conversationID: "account-1",
                direction: .incoming,
                body: Data("one".utf8),
                receivedAt: now,
                policy: .init(),
                status: "received"
            )
        )
        try history.insert(
            LocalMessage(
                id: "m2",
                conversationID: "account-1",
                direction: .outgoing,
                body: Data("two".utf8),
                receivedAt: now.addingTimeInterval(1),
                policy: .init(),
                status: "sent"
            )
        )
        try history.insert(
            LocalMessage(
                id: "m3",
                conversationID: "account-2",
                direction: .incoming,
                body: Data("other".utf8),
                receivedAt: now.addingTimeInterval(2),
                policy: .init(),
                status: "received"
            )
        )
        try history.insertAttachment(
            LocalAttachment(
                messageId: "m1",
                fileId: fileId,
                chunkCount: 1,
                plaintextSize: 3,
                fileName: "a.bin",
                mimeType: "application/octet-stream",
                fileKey: Data(repeating: 5, count: 32),
                ownerDevice: "device-1",
                sha256: Data(repeating: 6, count: 32),
                expiresAt: now.addingTimeInterval(60)
            )
        )
        try history.insertChunk(
            LocalAttachmentChunk(
                fileId: fileId,
                index: 0,
                ciphertext: Data([1, 2, 3]),
                expiresAt: now.addingTimeInterval(60)
            )
        )

        let deleted = try history.deleteConversation(conversationID: "account-1")

        XCTAssertEqual(deleted, 2)
        XCTAssertTrue(try history.messages(conversationID: "account-1").isEmpty)
        XCTAssertEqual(try history.messages(conversationID: "account-2").count, 1)
        XCTAssertNil(try history.attachmentForMessage("m1"))
        XCTAssertTrue(try history.attachmentChunks(fileId: fileId).isEmpty)
    }

    func testSignalStoreWipeClearsKeyValueStorage() throws {
        let kv = try SQLCipherKeyValueStorage(database: database)
        let store = try TesseraSignalStore(
            storage: kv,
            localAddress: try ProtocolAddress(name: "local", deviceId: 1)
        )
        let context = TesseraStoreContext()
        XCTAssertNotNil(try store.identityKeyPair(context: context))
        try store.wipeAll()
        XCTAssertThrowsError(try store.identityKeyPair(context: context))
        XCTAssertNil(try kv.data(forKey: "signal.identity.local"))
    }
}
