import AuthenticationServices
import Foundation
import UIKit

public enum PasskeyCeremonyError: Error, Sendable {
    case invalidOptions(String)
    case noCredential
    case alreadyInProgress
    case failed(String)
}

/// Pure WebAuthn response JSON builders. Apple's ASAuthorization returns raw
/// binary fields; the server expects the standard JSON shape with base64url
/// fields.
public enum PasskeyResponseBuilder {
    public static func registration(
        credentialID: Data,
        clientDataJSON: Data,
        attestationObject: Data?
    ) throws -> String {
        guard let attestationObject else {
            throw PasskeyCeremonyError.noCredential
        }
        return try json([
            "id": Base64URL.encode(credentialID),
            "rawId": Base64URL.encode(credentialID),
            "type": "public-key",
            "response": [
                "clientDataJSON": Base64URL.encode(clientDataJSON),
                "attestationObject": Base64URL.encode(attestationObject),
            ],
            "clientExtensionResults": [:],
        ])
    }

    public static func assertion(
        credentialID: Data,
        clientDataJSON: Data,
        authenticatorData: Data,
        signature: Data,
        userHandle: Data?
    ) throws -> String {
        var response: [String: Any] = [
            "clientDataJSON": Base64URL.encode(clientDataJSON),
            "authenticatorData": Base64URL.encode(authenticatorData),
            "signature": Base64URL.encode(signature),
        ]
        if let userHandle, !userHandle.isEmpty {
            response["userHandle"] = Base64URL.encode(userHandle)
        }
        return try json([
            "id": Base64URL.encode(credentialID),
            "rawId": Base64URL.encode(credentialID),
            "type": "public-key",
            "response": response,
            "clientExtensionResults": [:],
        ])
    }

    private static func json(_ object: [String: Any]) throws -> String {
        let data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        guard let text = String(data: data, encoding: .utf8) else {
            throw PasskeyCeremonyError.invalidOptions("response encoding failed")
        }
        return text
    }
}

struct WebAuthnRegistrationOptions {
    let relyingPartyID: String
    let challenge: Data
    let userID: Data
    let userName: String
    let userVerification: ASAuthorizationPublicKeyCredentialUserVerificationPreference
    let attestation: ASAuthorizationPublicKeyCredentialAttestationKind
    let excludeCredentials: [ASAuthorizationPlatformPublicKeyCredentialDescriptor]
}

struct WebAuthnAssertionOptions {
    let relyingPartyID: String
    let challenge: Data
    let userVerification: ASAuthorizationPublicKeyCredentialUserVerificationPreference
    let allowCredentials: [ASAuthorizationPlatformPublicKeyCredentialDescriptor]
}

enum WebAuthnOptionsParser {
    static func registration(_ json: String) throws -> WebAuthnRegistrationOptions {
        let object = try object(json)
        guard let rp = object["rp"] as? [String: Any],
              let rpID = rp["id"] as? String, !rpID.isEmpty,
              let user = object["user"] as? [String: Any],
              let userIDString = user["id"] as? String,
              let userName = user["name"] as? String, !userName.isEmpty,
              let challengeString = object["challenge"] as? String else {
            throw PasskeyCeremonyError.invalidOptions("missing registration fields")
        }
        let selection = object["authenticatorSelection"] as? [String: Any] ?? [:]
        let attestation = object["attestation"] as? String ?? "none"
        return WebAuthnRegistrationOptions(
            relyingPartyID: rpID,
            challenge: try Base64URL.decode(challengeString),
            userID: try Base64URL.decode(userIDString),
            userName: userName,
            userVerification: userVerification(selection["userVerification"] as? String),
            attestation: attestationKind(attestation),
            excludeCredentials: try descriptors(object["excludeCredentials"])
        )
    }

    static func assertion(_ json: String) throws -> WebAuthnAssertionOptions {
        let object = try object(json)
        guard let rpID = object["rpId"] as? String, !rpID.isEmpty,
              let challengeString = object["challenge"] as? String else {
            throw PasskeyCeremonyError.invalidOptions("missing assertion fields")
        }
        return WebAuthnAssertionOptions(
            relyingPartyID: rpID,
            challenge: try Base64URL.decode(challengeString),
            userVerification: userVerification(object["userVerification"] as? String),
            allowCredentials: try descriptors(object["allowCredentials"])
        )
    }

    private static func object(_ json: String) throws -> [String: Any] {
        guard let data = json.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw PasskeyCeremonyError.invalidOptions("invalid WebAuthn options JSON")
        }
        return object
    }

    private static func descriptors(_ value: Any?) throws
        -> [ASAuthorizationPlatformPublicKeyCredentialDescriptor] {
        guard let items = value as? [[String: Any]] else { return [] }
        return try items.map { item in
            guard let id = item["id"] as? String else {
                throw PasskeyCeremonyError.invalidOptions("missing credential id")
            }
            return ASAuthorizationPlatformPublicKeyCredentialDescriptor(
                credentialID: try Base64URL.decode(id)
            )
        }
    }

    private static func userVerification(
        _ value: String?
    ) -> ASAuthorizationPublicKeyCredentialUserVerificationPreference {
        switch value {
        case "required": return .required
        case "discouraged": return .discouraged
        default: return .preferred
        }
    }

    private static func attestationKind(
        _ value: String?
    ) -> ASAuthorizationPublicKeyCredentialAttestationKind {
        switch value {
        case "direct": return .direct
        case "indirect": return .indirect
        case "enterprise": return .enterprise
        default: return .none
        }
    }
}

/// Runs the Apple passkey ceremony with AuthenticationServices and returns
/// the WebAuthn response JSON that TesseraAuthClient's complete/verify methods
/// expect. The UI supplies the presentation anchor (its window).
@MainActor
public final class PasskeyCeremony: NSObject,
    ASAuthorizationControllerDelegate,
    ASAuthorizationControllerPresentationContextProviding {
    private var continuation: CheckedContinuation<String, Error>?
    private var responseBuilder: ((ASAuthorization) throws -> String)?
    private var controller: ASAuthorizationController?
    private var anchor: ASPresentationAnchor?

    public override init() {
        super.init()
    }

    public func registration(
        options: PasskeyOptions,
        presentationAnchor: ASPresentationAnchor
    ) async throws -> String {
        let parsed = try WebAuthnOptionsParser.registration(options.optionsJson)
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(
            relyingPartyIdentifier: parsed.relyingPartyID
        )
        let request = provider.createCredentialRegistrationRequest(
            challenge: parsed.challenge,
            name: parsed.userName,
            userID: parsed.userID
        )
        request.userVerificationPreference = parsed.userVerification
        request.attestationPreference = parsed.attestation
        if #available(iOS 17.4, *) {
            request.excludedCredentials = parsed.excludeCredentials
        }
        return try await perform([request], anchor: presentationAnchor) { authorization in
            guard let registration = authorization.credential
                as? ASAuthorizationPlatformPublicKeyCredentialRegistration else {
                throw PasskeyCeremonyError.noCredential
            }
            return try PasskeyResponseBuilder.registration(
                credentialID: registration.credentialID,
                clientDataJSON: registration.rawClientDataJSON,
                attestationObject: registration.rawAttestationObject
            )
        }
    }

    public func assertion(
        options: PasskeyOptions,
        presentationAnchor: ASPresentationAnchor
    ) async throws -> String {
        let parsed = try WebAuthnOptionsParser.assertion(options.optionsJson)
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(
            relyingPartyIdentifier: parsed.relyingPartyID
        )
        let request = provider.createCredentialAssertionRequest(challenge: parsed.challenge)
        request.userVerificationPreference = parsed.userVerification
        request.allowedCredentials = parsed.allowCredentials
        return try await perform([request], anchor: presentationAnchor) { authorization in
            guard let assertion = authorization.credential
                as? ASAuthorizationPlatformPublicKeyCredentialAssertion else {
                throw PasskeyCeremonyError.noCredential
            }
            return try PasskeyResponseBuilder.assertion(
                credentialID: assertion.credentialID,
                clientDataJSON: assertion.rawClientDataJSON,
                authenticatorData: assertion.rawAuthenticatorData,
                signature: assertion.signature,
                userHandle: assertion.userID
            )
        }
    }

    private func perform(
        _ requests: [ASAuthorizationRequest],
        anchor: ASPresentationAnchor,
        responseBuilder: @escaping (ASAuthorization) throws -> String
    ) async throws -> String {
        guard continuation == nil else {
            throw PasskeyCeremonyError.alreadyInProgress
        }
        self.anchor = anchor
        self.responseBuilder = responseBuilder
        return try await withCheckedThrowingContinuation { continuation in
            self.continuation = continuation
            let controller = ASAuthorizationController(authorizationRequests: requests)
            controller.delegate = self
            controller.presentationContextProvider = self
            self.controller = controller
            controller.performRequests()
        }
    }

    public func authorizationController(
        controller: ASAuthorizationController,
        didCompleteWithAuthorization authorization: ASAuthorization
    ) {
        guard let continuation, let responseBuilder else {
            finish(.failure(PasskeyCeremonyError.noCredential))
            return
        }
        do {
            finish(.success(try responseBuilder(authorization)))
        } catch {
            finish(.failure(error))
        }
    }

    public func authorizationController(
        controller: ASAuthorizationController,
        didCompleteWithError error: Error
    ) {
        finish(.failure(PasskeyCeremonyError.failed(error.localizedDescription)))
    }

    public func presentationAnchor(
        for controller: ASAuthorizationController
    ) -> ASPresentationAnchor {
        anchor ?? ASPresentationAnchor()
    }

    private func finish(_ result: Result<String, Error>) {
        let continuation = self.continuation
        self.continuation = nil
        self.responseBuilder = nil
        self.controller = nil
        self.anchor = nil
        switch result {
        case .success(let value):
            continuation?.resume(returning: value)
        case .failure(let error):
            continuation?.resume(throwing: error)
        }
    }
}
