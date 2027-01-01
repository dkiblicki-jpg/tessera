import CryptoKit
import Foundation
import Security

/// ES256 DPoP key. On a device with Secure Enclave it uses a non-exportable
/// P-256 signing key there; otherwise it deliberately falls back to a P-256
/// key stored in the device-only Keychain. No private key is ever logged or
/// exported to the app layer.
public final class DPoPKey {
    public let publicKeyX963: Data

    private let secureKey: SecureEnclave.P256.Signing.PrivateKey?
    private let softwareKey: P256.Signing.PrivateKey?

    public init(secureEnclaveKey: SecureEnclave.P256.Signing.PrivateKey) {
        self.secureKey = secureEnclaveKey
        self.softwareKey = nil
        self.publicKeyX963 = secureEnclaveKey.publicKey.x963Representation
    }

    /// Used when Secure Enclave is unavailable and by tests with ephemeral,
    /// randomly generated P-256 keys. Not a production default on capable
    /// hardware.
    public init(softwareKey: P256.Signing.PrivateKey) {
        self.secureKey = nil
        self.softwareKey = softwareKey
        self.publicKeyX963 = softwareKey.publicKey.x963Representation
    }

    /// Public JWK used by device registration. Public coordinates only.
    public var publicJwk: [String: Any] {
        guard publicKeyX963.count == 65, publicKeyX963[0] == 0x04 else {
            return [:]
        }
        let x = publicKeyX963.subdata(in: 1..<33)
        let y = publicKeyX963.subdata(in: 33..<65)
        return [
            "kty": "EC",
            "crv": "P-256",
            "x": Base64URL.encode(x),
            "y": Base64URL.encode(y),
        ]
    }

    public static func loadOrCreate(keychain: KeychainStore,
                                    kindAccount: String = "tessera.dpop.kind",
                                    keyAccount: String = "tessera.dpop.key") throws -> DPoPKey {
        let existingKind = try keychain.get(kindAccount)
        let existingData = try keychain.get(keyAccount)
        if existingKind != nil || existingData != nil {
            guard let kind = existingKind, let data = existingData else {
                throw TesseraError.cryptography("incomplete DPoP key metadata")
            }
            let kindString = String(decoding: kind, as: UTF8.self)
            switch kindString {
            case "se":
                let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: data)
                return DPoPKey(secureEnclaveKey: key)
            case "software":
                let key = try P256.Signing.PrivateKey(rawRepresentation: data)
                return DPoPKey(softwareKey: key)
            default:
                throw TesseraError.cryptography("unknown DPoP key kind")
            }
        }

        if SecureEnclave.isAvailable {
            let key = try SecureEnclave.P256.Signing.PrivateKey()
            try keychain.set(Data("se".utf8), for: kindAccount)
            try keychain.set(key.dataRepresentation, for: keyAccount)
            return DPoPKey(secureEnclaveKey: key)
        }

        let key = P256.Signing.PrivateKey()
        try keychain.set(Data("software".utf8), for: kindAccount)
        try keychain.set(key.rawRepresentation, for: keyAccount)
        return DPoPKey(softwareKey: key)
    }

    public func sign(_ input: Data) throws -> Data {
        if let key = secureKey {
            return try key.signature(for: input).rawRepresentation
        }
        guard let key = softwareKey else {
            throw TesseraError.cryptography("DPoP key is not initialized")
        }
        return try key.signature(for: input).rawRepresentation
    }
}

/// Creates DPoP proofs for a specific HTTP method and target. The proof is a
/// JWS ES256 with an embedded public JWK. `ath` binds the access token.
public enum DPoPProof {
    public static func create(method: String,
                              url: URL,
                              accessToken: String?,
                              key: DPoPKey,
                              now: Date = Date(),
                              jti: String = UUID().uuidString) throws -> String {
        guard key.publicKeyX963.count == 65, key.publicKeyX963[0] == 0x04 else {
            throw TesseraError.cryptography("DPoP public key is not an uncompressed P-256 point")
        }
        let x = key.publicKeyX963.subdata(in: 1..<33)
        let y = key.publicKeyX963.subdata(in: 33..<65)
        let header: [String: Any] = [
            "typ": "dpop+jwt",
            "alg": "ES256",
            "jwk": [
                "kty": "EC",
                "crv": "P-256",
                "x": Base64URL.encode(x),
                "y": Base64URL.encode(y),
            ],
        ]
        var components = URLComponents(url: url, resolvingAgainstBaseURL: false)
        components?.query = nil
        components?.fragment = nil
        guard let htu = components?.string, !htu.isEmpty else {
            throw TesseraError.invalidInput("invalid DPoP target URL")
        }
        var payload: [String: Any] = [
            "htm": method.uppercased(),
            "htu": htu,
            "iat": Int(now.timeIntervalSince1970),
            "jti": jti,
        ]
        if let token = accessToken {
            payload["ath"] = Base64URL.encode(Data(SHA256.hash(data: Data(token.utf8))))
        }
        let headerData = try JSONSerialization.data(withJSONObject: header, options: [.sortedKeys])
        let payloadData = try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
        let signingInput = "\(Base64URL.encode(headerData)).\(Base64URL.encode(payloadData))"
        let signature = try key.sign(Data(signingInput.utf8))
        return "\(signingInput).\(Base64URL.encode(signature))"
    }
}
