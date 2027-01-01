import CryptoKit
import Foundation
import XCTest
@testable import TesseraCore

final class DPoPTests: XCTestCase {
    func testProofShapeAndSignature() throws {
        let softwareKey = P256.Signing.PrivateKey()
        let key = DPoPKey(softwareKey: softwareKey)
        let proof = try DPoPProof.create(
            method: "POST",
            url: URL(string: "https://relay.example/v1/relay/envelopes?ignored=1")!,
            accessToken: "access-token",
            key: key,
            now: Date(timeIntervalSince1970: 1_700_000_000),
            jti: "fixed-jti"
        )
        let parts = proof.split(separator: ".")
        XCTAssertEqual(parts.count, 3)
        let headerData = try Base64URL.decode(String(parts[0]))
        let payloadData = try Base64URL.decode(String(parts[1]))
        let signatureData = try Base64URL.decode(String(parts[2]))
        XCTAssertEqual(signatureData.count, 64)

        let header = try XCTUnwrap(
            JSONSerialization.jsonObject(with: headerData) as? [String: Any]
        )
        XCTAssertEqual(header["typ"] as? String, "dpop+jwt")
        XCTAssertEqual(header["alg"] as? String, "ES256")
        let jwk = try XCTUnwrap(header["jwk"] as? [String: String])
        XCTAssertEqual(jwk["kty"], "EC")
        XCTAssertEqual(jwk["crv"], "P-256")

        let payload = try XCTUnwrap(
            JSONSerialization.jsonObject(with: payloadData) as? [String: Any]
        )
        XCTAssertEqual(payload["htm"] as? String, "POST")
        XCTAssertEqual(payload["htu"] as? String, "https://relay.example/v1/relay/envelopes")
        XCTAssertEqual(payload["iat"] as? Int, 1_700_000_000)
        XCTAssertEqual(payload["jti"] as? String, "fixed-jti")
        XCTAssertEqual(
            payload["ath"] as? String,
            Base64URL.encode(Data(SHA256.hash(data: Data("access-token".utf8))))
        )

        let publicKey = try P256.Signing.PublicKey(x963Representation: key.publicKeyX963)
        let signature = try P256.Signing.ECDSASignature(rawRepresentation: signatureData)
        let signingInput = Data("\(parts[0]).\(parts[1])".utf8)
        XCTAssertTrue(publicKey.isValidSignature(signature, for: signingInput))
    }

    func testPublicKeyIsUncompressedP256() {
        let softwareKey = P256.Signing.PrivateKey()
        let key = DPoPKey(softwareKey: softwareKey)
        XCTAssertEqual(key.publicKeyX963.count, 65)
        XCTAssertEqual(key.publicKeyX963.first, 0x04)
    }
}
