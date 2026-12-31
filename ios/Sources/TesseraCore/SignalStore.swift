import Foundation
import LibSignalClient

public enum SignalStoreError: Error, Sendable {
    case missingRecord(String)
    case invalidRecord(String)
    case keyChangePending
}

public final class TesseraStoreContext: StoreContext {
    public init() {}
}

public struct PendingKeyChange {
    public let address: ProtocolAddress
    public let previousIdentity: Data
    public let currentIdentity: Data
}

/// libsignal identity/prekey/session/sender-key store backed by opaque
/// KeyValueStorage. Production uses SQLCipher; tests use in-memory storage.
/// No X3DH/PQXDH/Double Ratchet is implemented here: all protocol operations
/// are delegated to LibSignalClient.
public final class TesseraSignalStore: IdentityKeyStore, PreKeyStore, SignedPreKeyStore,
    KyberPreKeyStore, SessionStore, SenderKeyStore {
    private let storage: KeyValueStorage
    public let localAddress: ProtocolAddress

    private let localIdentityKey = "signal.identity.local"
    private let localRegistrationKey = "signal.registration.local"
    private let identityPrefix = "signal.identity.remote."
    private let previousPrefix = "signal.identity.previous."
    private let pendingPrefix = "signal.identity.pending."
    private let receivedPrefix = "signal.identity.received."
    private let preKeyPrefix = "signal.prekey."
    private let signedPreKeyPrefix = "signal.signedprekey."
    private let kyberPreKeyPrefix = "signal.kyberprekey."
    private let sessionPrefix = "signal.session."
    private let senderKeyPrefix = "signal.senderkey."

    public init(storage: KeyValueStorage, localAddress: ProtocolAddress) throws {
        self.storage = storage
        self.localAddress = localAddress
        if try storage.data(forKey: localIdentityKey) == nil {
            let generated = IdentityKeyPair.generate()
            try storage.setData(generated.serialize(), forKey: localIdentityKey)
        }
        if try storage.data(forKey: localRegistrationKey) == nil {
            let id = UInt32.random(in: 1...16_383)
            var little = id.littleEndian
            let data = withUnsafeBytes(of: &little) { Data($0) }
            try storage.setData(data, forKey: localRegistrationKey)
        }
    }

    /// Wipes every Signal identity/prekey/session/sender-key record. Only the
    /// production SQLCipher-backed store is supported; account deletion calls
    /// this after the server accepts deletion.
    public func wipeAll() throws {
        guard let sql = storage as? SQLCipherKeyValueStorage else {
            throw TesseraError.storage("signal store cannot be wiped")
        }
        try sql.removeAll()
    }

    // MARK: IdentityKeyStore

    public func identityKeyPair(context: StoreContext) throws -> IdentityKeyPair {
        guard let data = try storage.data(forKey: localIdentityKey) else {
            throw SignalStoreError.missingRecord("local identity")
        }
        return try IdentityKeyPair(bytes: data)
    }

    public func localRegistrationId(context: StoreContext) throws -> UInt32 {
        guard let data = try storage.data(forKey: localRegistrationKey), data.count == 4 else {
            throw SignalStoreError.missingRecord("local registration id")
        }
        return data.withUnsafeBytes { raw in
            let b = raw.bindMemory(to: UInt8.self)
            return UInt32(b[0]) | (UInt32(b[1]) << 8) | (UInt32(b[2]) << 16) | (UInt32(b[3]) << 24)
        }
    }

    public func saveIdentity(_ identity: IdentityKey,
                             for address: ProtocolAddress,
                             context: StoreContext) throws -> IdentityChange {
        let key = try identityKey(address)
        let serialized = identity.serialize()
        guard let oldData = try storage.data(forKey: identityPrefix + key) else {
            try storage.setData(serialized, forKey: identityPrefix + key)
            try storage.setData(Data("1".utf8), forKey: "signal.identity.verified.\(key)")
            return .newOrUnchanged
        }
        let old = try IdentityKey(bytes: oldData)
        if old == identity {
            return .newOrUnchanged
        }
        try storage.setData(oldData, forKey: previousPrefix + key)
        try storage.setData(serialized, forKey: identityPrefix + key)
        try storage.setData(Data("1".utf8), forKey: pendingPrefix + key)
        try storage.setData(Data("0".utf8), forKey: "signal.identity.verified.\(key)")
        return .replacedExisting
    }

    public func isTrustedIdentity(_ identity: IdentityKey,
                                  for address: ProtocolAddress,
                                  direction: Direction,
                                  context: StoreContext) throws -> Bool {
        // Accept at the protocol layer so the identity is recorded and the
        // user can be shown the safety-number change. Outbound sends are
        // independently blocked while a pending change exists.
        return true
    }

    public func identity(for address: ProtocolAddress, context: StoreContext) throws -> IdentityKey? {
        let key = try identityKey(address)
        guard let data = try storage.data(forKey: identityPrefix + key) else { return nil }
        return try IdentityKey(bytes: data)
    }

    public func recordReceivedIdentity(_ identity: IdentityKey,
                                       for address: ProtocolAddress,
                                       context: StoreContext) throws {
        let key = try identityKey(address)
        try storage.setData(identity.serialize(), forKey: receivedPrefix + key)
    }

    // MARK: key-change state

    public func isKeyChangePending(for address: ProtocolAddress) -> Bool {
        guard let key = try? identityKey(address) else { return false }
        return (try? storage.data(forKey: pendingPrefix + key)) != nil
    }

    public func pendingKeyChange(for address: ProtocolAddress) throws -> PendingKeyChange? {
        let key = try identityKey(address)
        guard let previous = try storage.data(forKey: previousPrefix + key),
              let current = try storage.data(forKey: identityPrefix + key) else {
            return nil
        }
        return PendingKeyChange(address: address, previousIdentity: previous, currentIdentity: current)
    }

    public func markKeyChangeVerified(for address: ProtocolAddress) throws {
        let key = try identityKey(address)
        try storage.removeData(forKey: pendingPrefix + key)
        try storage.setData(Data("1".utf8), forKey: "signal.identity.verified.\(key)")
    }

    // MARK: PreKeyStore

    public func loadPreKey(id: UInt32, context: StoreContext) throws -> PreKeyRecord {
        guard let data = try storage.data(forKey: preKeyPrefix + String(id)) else {
            throw SignalStoreError.missingRecord("prekey \(id)")
        }
        return try PreKeyRecord(bytes: data)
    }

    public func storePreKey(_ record: PreKeyRecord, id: UInt32, context: StoreContext) throws {
        try storage.setData(record.serialize(), forKey: preKeyPrefix + String(id))
    }

    public func removePreKey(id: UInt32, context: StoreContext) throws {
        try storage.removeData(forKey: preKeyPrefix + String(id))
    }

    // MARK: SignedPreKeyStore

    public func loadSignedPreKey(id: UInt32, context: StoreContext) throws -> SignedPreKeyRecord {
        guard let data = try storage.data(forKey: signedPreKeyPrefix + String(id)) else {
            throw SignalStoreError.missingRecord("signed prekey \(id)")
        }
        return try SignedPreKeyRecord(bytes: data)
    }

    public func storeSignedPreKey(_ record: SignedPreKeyRecord, id: UInt32, context: StoreContext) throws {
        try storage.setData(record.serialize(), forKey: signedPreKeyPrefix + String(id))
    }

    // MARK: KyberPreKeyStore

    public func loadKyberPreKey(id: UInt32, context: StoreContext) throws -> KyberPreKeyRecord {
        guard let data = try storage.data(forKey: kyberPreKeyPrefix + String(id)) else {
            throw SignalStoreError.missingRecord("kyber prekey \(id)")
        }
        return try KyberPreKeyRecord(bytes: data)
    }

    public func storeKyberPreKey(_ record: KyberPreKeyRecord, id: UInt32, context: StoreContext) throws {
        try storage.setData(record.serialize(), forKey: kyberPreKeyPrefix + String(id))
    }

    public func markKyberPreKeyUsed(id: UInt32,
                                    signedPreKeyId: UInt32,
                                    baseKey: PublicKey,
                                    context: StoreContext) throws {
        // Kyber prekeys are one-time. libsignal invokes this after successful use.
        try storage.removeData(forKey: kyberPreKeyPrefix + String(id))
    }

    // MARK: SessionStore

    public func loadSession(for address: ProtocolAddress, context: StoreContext) throws -> SessionRecord? {
        let key = try sessionKey(address)
        guard let data = try storage.data(forKey: sessionPrefix + key) else { return nil }
        return try SessionRecord(bytes: data)
    }

    public func loadExistingSessions(for addresses: [ProtocolAddress], context: StoreContext) throws -> [SessionRecord] {
        var records: [SessionRecord] = []
        for address in addresses {
            if let record = try loadSession(for: address, context: context) {
                records.append(record)
            }
        }
        return records
    }

    public func storeSession(_ record: SessionRecord, for address: ProtocolAddress, context: StoreContext) throws {
        try storage.setData(record.serialize(), forKey: sessionPrefix + (try sessionKey(address)))
    }

    // MARK: SenderKeyStore

    public func storeSenderKey(from sender: ProtocolAddress,
                               distributionId: UUID,
                               record: SenderKeyRecord,
                               context: StoreContext) throws {
        try storage.setData(
            record.serialize(),
            forKey: senderKeyPrefix + (try sessionKey(sender)) + "." + distributionId.uuidString
        )
    }

    public func loadSenderKey(from sender: ProtocolAddress,
                              distributionId: UUID,
                              context: StoreContext) throws -> SenderKeyRecord? {
        let key = senderKeyPrefix + (try sessionKey(sender)) + "." + distributionId.uuidString
        guard let data = try storage.data(forKey: key) else { return nil }
        return try SenderKeyRecord(bytes: data)
    }

    // MARK: keys

    private func identityKey(_ address: ProtocolAddress) throws -> String {
        return "\(address.name)#\(address.deviceId)"
    }

    private func sessionKey(_ address: ProtocolAddress) throws -> String {
        return "\(address.name)#\(address.deviceId)"
    }
}
