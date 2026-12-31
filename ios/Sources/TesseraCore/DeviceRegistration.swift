import Foundation
import LibSignalClient

/// Builds the public device registration object from the real libsignal store.
/// It contains only public identity/prekey material and the public DPoP JWK.
public final class SignalDeviceRegistrationProvider: DeviceRegistrationProviding {
    private let signal: SignalSessionManager
    private let dpopKey: DPoPKey
    private let deviceName: String
    private let platform = "ios"

    public init(signal: SignalSessionManager, dpopKey: DPoPKey, deviceName: String) {
        self.signal = signal
        self.dpopKey = dpopKey
        self.deviceName = deviceName
    }

    public func registration(attestationToken: String) throws -> [String: Any] {
        let bundle = try signal.generatePreKeyBundle()
        let signedPrekey = bundle.signedPrekey
        let kyberPrekey = bundle.kyberPrekey
        var oneTime = [[String: Any]]()
        if let prekey = bundle.prekey, let prekeyId = bundle.prekeyId {
            oneTime.append([
                "id": Int(prekeyId),
                "publicKey": Base64URL.encode(prekey.serialize()),
            ])
        }
        let signed: [String: Any] = [
            "id": Int(bundle.signedPrekeyId),
            "publicKey": Base64URL.encode(signedPrekey.serialize()),
            "signature": Base64URL.encode(bundle.signedPrekeySignature),
        ]
        let kyber: [String: Any] = [
            "id": Int(bundle.kyberPrekeyId),
            "publicKey": Base64URL.encode(kyberPrekey.serialize()),
            "signature": Base64URL.encode(bundle.kyberPrekeySignature),
        ]
        let jwk = dpopKey.publicJwk
        guard !jwk.isEmpty else {
            throw TesseraError.cryptography("invalid DPoP public key")
        }
        return [
            "name": deviceName,
            "platform": platform,
            "dpopJwk": jwk,
            "identityKey": Base64URL.encode(try bundle.identity.serialize()),
            "registrationId": Int(bundle.registrationId),
            "signedPreKey": signed,
            "kyberPreKey": kyber,
            "oneTimePreKeys": oneTime,
            "attestationToken": attestationToken,
        ]
    }
}
