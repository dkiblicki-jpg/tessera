import CryptoKit
import Foundation
import Security

/// Wraps the 256-bit SQLCipher DEK with a Secure Enclave P-256 ECDH key.
///
/// - SE private key: generated in the Secure Enclave and persisted as an
///   opaque `dataRepresentation` in the device-only Keychain.
/// - Per-wrap ephemeral P-256 key: software-generated, public half stored next
///   to the ciphertext.
/// - KEK: HKDF-SHA256(ECDH shared secret, fixed info).
/// - DEK: AES-256-GCM with the fixed purpose AAD.
///
/// If the Secure Enclave is unavailable this type fails closed. There is no
/// software-only DEK wrapping fallback; the local database cannot be opened.
public final class SecureEnclaveKeyVault {
    private let keychain: KeychainStore
    private let seKeyAccount: String
    private let wrappedKeyAccount: String

    public init(keychain: KeychainStore,
                seKeyAccount: String = "tessera.vault.se-p256",
                wrappedKeyAccount: String = "tessera.vault.wrapped-dek") {
        self.keychain = keychain
        self.seKeyAccount = seKeyAccount
        self.wrappedKeyAccount = wrappedKeyAccount
    }

    public func loadOrCreateDataKey() throws -> Data {
        guard SecureEnclave.isAvailable else {
            throw TesseraError.secureEnclaveUnavailable
        }
        let existingKeyData = try keychain.get(seKeyAccount)
        let existingWrapped = try keychain.get(wrappedKeyAccount)

        if let keyData = existingKeyData {
            guard let wrapped = existingWrapped else {
                throw TesseraError.storage("wrapped DEK is missing while SE key exists")
            }
            return try unwrap(wrapped, seKeyData: keyData)
        }

        guard existingWrapped == nil else {
            throw TesseraError.storage("SE key is missing while wrapped DEK exists")
        }

        let seKey = try SecureEnclave.P256.KeyAgreement.PrivateKey()
        let dataKey = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        var plain = dataKey
        defer { plain.resetBytes(in: 0..<plain.count) }
        let wrapped = try wrap(plain, seKey: seKey)
        try keychain.set(seKey.dataRepresentation, for: seKeyAccount)
        try keychain.set(wrapped, for: wrappedKeyAccount)
        return dataKey
    }

    public func deleteAll() throws {
        try keychain.delete(seKeyAccount)
        try keychain.delete(wrappedKeyAccount)
    }

    private func wrap(_ dataKey: Data, seKey: SecureEnclave.P256.KeyAgreement.PrivateKey) throws -> Data {
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let shared = try ephemeral.sharedSecretFromKeyAgreement(with: seKey.publicKey)
        let wrappingKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: shared),
            salt: Data(),
            info: Data("tessera.dek.wrap.v1".utf8),
            outputByteCount: 32
        )
        let sealed = try AES.GCM.seal(
            dataKey,
            using: wrappingKey,
            nonce: AES.GCM.Nonce(),
            authenticating: Data("tessera.dek.wrap.v1".utf8)
        )
        guard let combined = sealed.combined else {
            throw TesseraError.cryptography("AES-GCM combined representation unavailable")
        }
        var out = Data([1])
        out.append(ephemeral.publicKey.rawRepresentation)
        out.append(combined)
        return out
    }

    private func unwrap(_ blob: Data, seKeyData: Data) throws -> Data {
        guard blob.count >= 1 + 65 + 12 + 16, blob[0] == 1 else {
            throw TesseraError.cryptography("invalid wrapped DEK")
        }
        let ephemeralBytes = blob.subdata(in: 1..<66)
        let combined = blob.subdata(in: 66..<blob.count)
        let seKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: seKeyData)
        let ephemeral = try P256.KeyAgreement.PublicKey(rawRepresentation: ephemeralBytes)
        let shared = try seKey.sharedSecretFromKeyAgreement(with: ephemeral)
        let wrappingKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: shared),
            salt: Data(),
            info: Data("tessera.dek.wrap.v1".utf8),
            outputByteCount: 32
        )
        let box = try AES.GCM.SealedBox(combined: combined)
        return try AES.GCM.open(
            box,
            using: wrappingKey,
            authenticating: Data("tessera.dek.wrap.v1".utf8)
        )
    }
}
