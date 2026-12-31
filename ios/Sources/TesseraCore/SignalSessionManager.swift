import Foundation
import LibSignalClient

public enum SignalCiphertextType: String, Sendable {
    case whisper
    case preKey
}

public struct SignalCiphertext: Sendable {
    public let type: SignalCiphertextType
    public let data: Data

    public init(type: SignalCiphertextType, data: Data) {
        self.type = type
        self.data = data
    }
}

public struct SafetyNumber: Sendable, Equatable {
    public let displayable: String
    public let scannable: Data
}

/// High-level 1:1 Signal Protocol operations. All cryptography is delegated to
/// LibSignalClient; this type only wires stores and policy.
public final class SignalSessionManager {
    public let store: TesseraSignalStore
    public let localAddress: ProtocolAddress
    private let context = TesseraStoreContext()
    private let fingerprintIterations = 5_200

    public init(store: TesseraSignalStore) {
        self.store = store
        self.localAddress = store.localAddress
    }

    /// Ensures a signed prekey, a Kyber prekey, and a fresh one-time prekey,
    /// stores them, and returns a public bundle for the server.
    public func generatePreKeyBundle() throws -> PreKeyBundle {
        let identity = try store.identityKeyPair(context: context)
        let signed: SignedPreKeyRecord
        if let existing = try? store.loadSignedPreKey(id: 1, context: context) {
            signed = existing
        } else {
            let privateKey = PrivateKey.generate()
            let signature = identity.privateKey.generateSignature(
                message: privateKey.publicKey.serialize()
            )
            signed = try SignedPreKeyRecord(
                id: 1,
                timestamp: UInt64(Date().timeIntervalSince1970 * 1_000),
                privateKey: privateKey,
                signature: signature
            )
            try store.storeSignedPreKey(signed, id: 1, context: context)
        }

        let kyber: KyberPreKeyRecord
        if let existing = try? store.loadKyberPreKey(id: 1, context: context) {
            kyber = existing
        } else {
            let keyPair = KEMKeyPair.generate()
            let signature = identity.privateKey.generateSignature(
                message: keyPair.publicKey.serialize()
            )
            kyber = try KyberPreKeyRecord(
                id: 1,
                timestamp: UInt64(Date().timeIntervalSince1970 * 1_000),
                keyPair: keyPair,
                signature: signature
            )
            try store.storeKyberPreKey(kyber, id: 1, context: context)
        }

        let oneTimeID = UInt32.random(in: 1...0x7fff_ffff)
        let oneTimePrivate = PrivateKey.generate()
        let oneTime = try PreKeyRecord(id: oneTimeID, privateKey: oneTimePrivate)
        try store.storePreKey(oneTime, id: oneTimeID, context: context)

        return try PreKeyBundle(
            registrationId: try store.localRegistrationId(context: context),
            deviceId: localAddress.deviceId,
            prekeyId: oneTimeID,
            prekey: try oneTime.publicKey(),
            signedPrekeyId: signed.id,
            signedPrekey: try signed.publicKey(),
            signedPrekeySignature: signed.signature,
            identity: identity.identityKey,
            kyberPrekeyId: kyber.id,
            kyberPrekey: try kyber.publicKey(),
            kyberPrekeySignature: kyber.signature
        )
    }

    public func processPreKeyBundle(_ bundle: PreKeyBundle, from address: ProtocolAddress) throws {
        try LibSignalClient.processPreKeyBundle(
            bundle,
            for: address,
            ourAddress: localAddress,
            sessionStore: store,
            identityStore: store,
            context: context
        )
    }

    public func encrypt(_ plaintext: Data, for address: ProtocolAddress) throws -> SignalCiphertext {
        if store.isKeyChangePending(for: address) {
            throw SignalStoreError.keyChangePending
        }
        let message = try LibSignalClient.signalEncrypt(
            message: plaintext,
            for: address,
            localAddress: localAddress,
            sessionStore: store,
            identityStore: store,
            context: context
        )
        let type: SignalCiphertextType
        switch message.messageType {
        case .whisper:
            type = .whisper
        case .preKey:
            type = .preKey
        default:
            throw TesseraError.signal("unexpected ciphertext type for 1:1 message")
        }
        return SignalCiphertext(type: type, data: message.serialize())
    }

    public func decrypt(_ ciphertext: SignalCiphertext, from address: ProtocolAddress) throws -> Data {
        switch ciphertext.type {
        case .preKey:
            let message = try PreKeySignalMessage(bytes: ciphertext.data)
            return try LibSignalClient.signalDecryptPreKey(
                message: message,
                from: address,
                localAddress: localAddress,
                sessionStore: store,
                identityStore: store,
                preKeyStore: store,
                signedPreKeyStore: store,
                kyberPreKeyStore: store,
                context: context
            )
        case .whisper:
            let message = try SignalMessage(bytes: ciphertext.data)
            return try LibSignalClient.signalDecrypt(
                message: message,
                from: address,
                to: localAddress,
                sessionStore: store,
                identityStore: store,
                context: context
            )
        }
    }

    public func safetyNumber(with address: ProtocolAddress) throws -> SafetyNumber {
        guard let remote = try store.identity(for: address, context: context) else {
            throw SignalStoreError.missingRecord("remote identity")
        }
        let localIdentity = try store.identityKeyPair(context: context)
        let fingerprint = try NumericFingerprintGenerator(iterations: fingerprintIterations).create(
            version: 2,
            localIdentifier: Data(localAddress.name.utf8),
            localKey: localIdentity.publicKey,
            remoteIdentifier: Data(address.name.utf8),
            remoteKey: remote.publicKey
        )
        return SafetyNumber(
            displayable: fingerprint.displayable.formatted,
            scannable: fingerprint.scannable.encoding
        )
    }

    public func hasSession(for address: ProtocolAddress) throws -> Bool {
        try store.loadSession(for: address, context: context) != nil
    }

    /// Returns the stored remote identity bytes for sender authentication
    /// against the trusted directory.
    public func storedIdentityKey(for address: ProtocolAddress) throws -> Data? {
        try store.identity(for: address, context: context)?.serialize()
    }

    public func isKeyChangePending(for address: ProtocolAddress) -> Bool {
        return store.isKeyChangePending(for: address)
    }

    public func pendingKeyChange(for address: ProtocolAddress) throws -> PendingKeyChange? {
        return try store.pendingKeyChange(for: address)
    }

    public func verifyKeyChange(for address: ProtocolAddress) throws {
        try store.markKeyChangeVerified(for: address)
    }
}
