import CryptoKit
import DeviceCheck
import Foundation

/// One-shot platform attestation for an auth flow. The challenge is the
/// one-time registration/login ticket; App Attest's clientDataHash is
/// SHA-256(challenge). The returned token is the JSON object the server's
/// AppAttestVerifier expects.
public protocol AttestationProvider {
    func token(for challenge: String) async throws -> String
}

public struct AppAttestPayload: Codable, Sendable, Equatable {
    public let keyId: String
    public let attestation: String

    public init(keyId: String, attestation: String) {
        self.keyId = keyId
        self.attestation = attestation
    }
}

/// Generates a fresh App Attest key per registration/login and attests it with
/// the auth ticket as the challenge. The server verifies the Apple attestation
/// object; it does not trust any client-side verdict. No key or attestation is
/// logged.
public final class AppleAppAttestProvider: AttestationProvider {
    private let service: DCAppAttestService

    public init(service: DCAppAttestService = .shared) {
        self.service = service
    }

    public var isSupported: Bool {
        service.isSupported
    }

    public func token(for challenge: String) async throws -> String {
        guard service.isSupported else {
            throw TesseraError.unsupported("App Attest is not supported")
        }
        let clientDataHash = Data(SHA256.hash(data: Data(challenge.utf8)))
        let keyId = try await generateKey()
        let attestation = try await attestKey(keyId: keyId, clientDataHash: clientDataHash)
        let payload = AppAttestPayload(
            keyId: keyId,
            attestation: attestation.base64EncodedString()
        )
        let data = try JSONEncoder().encode(payload)
        guard let json = String(data: data, encoding: .utf8) else {
            throw TesseraError.cryptography("App Attest payload encoding failed")
        }
        return json
    }

    private func generateKey() async throws -> String {
        try await withCheckedThrowingContinuation { continuation in
            service.generateKey { keyId, error in
                if let error {
                    continuation.resume(throwing: error)
                } else if let keyId, !keyId.isEmpty {
                    continuation.resume(returning: keyId)
                } else {
                    continuation.resume(
                        throwing: TesseraError.cryptography("empty App Attest key id")
                    )
                }
            }
        }
    }

    private func attestKey(keyId: String, clientDataHash: Data) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            service.attestKey(keyId, clientDataHash: clientDataHash) { data, error in
                if let error {
                    continuation.resume(throwing: error)
                } else if let data, !data.isEmpty {
                    continuation.resume(returning: data)
                } else {
                    continuation.resume(
                        throwing: TesseraError.cryptography("empty App Attest object")
                    )
                }
            }
        }
    }
}
