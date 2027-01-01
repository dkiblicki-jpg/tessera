import Foundation
import LibSignalClient
import XCTest
@testable import TesseraCore

final class SignalSessionTests: XCTestCase {
    private func makeStore(name: String) throws -> TesseraSignalStore {
        return try TesseraSignalStore(
            storage: InMemoryKeyValueStorage(),
            localAddress: ProtocolAddress(name: name, deviceId: 1)
        )
    }

    func testPreKeyBundleAndBidirectionalSessionRoundtrip() throws {
        let aliceStore = try makeStore(name: "alice")
        let bobStore = try makeStore(name: "bob")
        let alice = SignalSessionManager(store: aliceStore)
        let bob = SignalSessionManager(store: bobStore)
        let aliceAddress = try ProtocolAddress(name: "alice", deviceId: 1)
        let bobAddress = try ProtocolAddress(name: "bob", deviceId: 1)

        let bundle = try bob.generatePreKeyBundle()
        try alice.processPreKeyBundle(bundle, from: bobAddress)

        let first = try alice.encrypt(Data("hello from Alice".utf8), for: bobAddress)
        XCTAssertEqual(try bob.decrypt(first, from: aliceAddress), Data("hello from Alice".utf8))

        let reply = try bob.encrypt(Data("hello from Bob".utf8), for: aliceAddress)
        XCTAssertEqual(try alice.decrypt(reply, from: bobAddress), Data("hello from Bob".utf8))

        let aliceSafety = try alice.safetyNumber(with: bobAddress)
        let bobSafety = try bob.safetyNumber(with: aliceAddress)
        XCTAssertFalse(aliceSafety.displayable.isEmpty)
        XCTAssertFalse(aliceSafety.scannable.isEmpty)
        XCTAssertEqual(aliceSafety.displayable, bobSafety.displayable)
    }

    func testIdentityChangeBlocksSendUntilVerified() throws {
        let aliceStore = try makeStore(name: "alice")
        let bobStore = try makeStore(name: "bob")
        let alice = SignalSessionManager(store: aliceStore)
        let bob = SignalSessionManager(store: bobStore)
        let aliceAddress = try ProtocolAddress(name: "alice", deviceId: 1)
        let bobAddress = try ProtocolAddress(name: "bob", deviceId: 1)

        let bundle = try bob.generatePreKeyBundle()
        try alice.processPreKeyBundle(bundle, from: bobAddress)
        _ = try alice.encrypt(Data("establish".utf8), for: bobAddress)

        let priorAlice = IdentityKeyPair.generate().identityKey
        _ = try bobStore.saveIdentity(
            priorAlice,
            for: aliceAddress,
            context: TesseraStoreContext()
        )
        let replacement = IdentityKeyPair.generate().identityKey
        let change = try bobStore.saveIdentity(
            replacement,
            for: aliceAddress,
            context: TesseraStoreContext()
        )
        if case .replacedExisting = change {
            // expected
        } else {
            XCTFail("expected replacedExisting")
        }
        XCTAssertTrue(bob.isKeyChangePending(for: aliceAddress))
        XCTAssertNotNil(try bob.pendingKeyChange(for: aliceAddress))
        XCTAssertThrowsError(try bob.encrypt(Data("blocked".utf8), for: aliceAddress))

        try bob.verifyKeyChange(for: aliceAddress)
        XCTAssertFalse(bob.isKeyChangePending(for: aliceAddress))
    }
}
