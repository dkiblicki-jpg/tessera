import AuthenticationServices
import Foundation
import XCTest
@testable import TesseraCore

final class PasskeyCeremonyTests: XCTestCase {
    func testRegistrationResponseJSONShape() throws {
        let json = try PasskeyResponseBuilder.registration(
            credentialID: Data([1, 2, 3]),
            clientDataJSON: Data("client".utf8),
            attestationObject: Data("attestation".utf8)
        )
        let object = try JSONSerialization.jsonObject(with: Data(json.utf8)) as! [String: Any]
        XCTAssertEqual(object["id"] as? String, "AQID")
        XCTAssertEqual(object["rawId"] as? String, "AQID")
        XCTAssertEqual(object["type"] as? String, "public-key")
        let response = try XCTUnwrap(object["response"] as? [String: Any])
        XCTAssertEqual(response["clientDataJSON"] as? String, "Y2xpZW50")
        XCTAssertEqual(response["attestationObject"] as? String, "YXR0ZXN0YXRpb24")
        XCTAssertNotNil(object["clientExtensionResults"])
    }

    func testAssertionResponseJSONShape() throws {
        let json = try PasskeyResponseBuilder.assertion(
            credentialID: Data([4, 5, 6]),
            clientDataJSON: Data("client".utf8),
            authenticatorData: Data("auth".utf8),
            signature: Data([7, 8]),
            userHandle: Data([9])
        )
        let object = try JSONSerialization.jsonObject(with: Data(json.utf8)) as! [String: Any]
        XCTAssertEqual(object["id"] as? String, "BAUG")
        let response = try XCTUnwrap(object["response"] as? [String: Any])
        XCTAssertEqual(response["clientDataJSON"] as? String, "Y2xpZW50")
        XCTAssertEqual(response["authenticatorData"] as? String, "YXV0aA")
        XCTAssertEqual(response["signature"] as? String, "Bwg")
        XCTAssertEqual(response["userHandle"] as? String, "CQ")
    }

    func testParsesRegistrationAndAssertionOptions() throws {
        let registration = """
        {
          "rp": {"id": "auth.tessera.example", "name": "Tessera"},
          "user": {"id": "AQIDBA", "name": "+79990000000", "displayName": "User"},
          "challenge": "aGVsbG8",
          "attestation": "direct",
          "authenticatorSelection": {"userVerification": "required", "residentKey": "required"},
          "excludeCredentials": [{"id": "AQID", "type": "public-key"}]
        }
        """
        let parsed = try WebAuthnOptionsParser.registration(registration)
        XCTAssertEqual(parsed.relyingPartyID, "auth.tessera.example")
        XCTAssertEqual(parsed.userName, "+79990000000")
        XCTAssertEqual(parsed.challenge, Data("hello".utf8))
        XCTAssertEqual(parsed.excludeCredentials.count, 1)
        XCTAssertEqual(parsed.userVerification, .required)
        XCTAssertEqual(parsed.attestation, .direct)

        let assertion = """
        {
          "rpId": "auth.tessera.example",
          "challenge": "aGVsbG8",
          "userVerification": "preferred",
          "allowCredentials": [{"id": "AQID", "type": "public-key"}]
        }
        """
        let assertionOptions = try WebAuthnOptionsParser.assertion(assertion)
        XCTAssertEqual(assertionOptions.relyingPartyID, "auth.tessera.example")
        XCTAssertEqual(assertionOptions.allowCredentials.count, 1)
        XCTAssertEqual(assertionOptions.userVerification, .preferred)
    }

    func testRejectsMalformedOptions() {
        XCTAssertThrowsError(try WebAuthnOptionsParser.registration("{}"))
        XCTAssertThrowsError(try WebAuthnOptionsParser.assertion("not-json"))
    }
}
