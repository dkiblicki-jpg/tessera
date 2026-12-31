import CryptoKit
import Foundation
import XCTest
@testable import TesseraCore

final class InMemoryAuthTokenStore: AuthTokenStore {
    private var bundle: TokenBundle?

    func load() throws -> TokenBundle? {
        bundle
    }

    func save(_ bundle: TokenBundle) throws {
        self.bundle = bundle
    }

    func clear() throws {
        bundle = nil
    }
}

final class FakeAttestationProvider: AttestationProvider {
    private(set) var challenges: [String] = []

    func token(for challenge: String) async throws -> String {
        challenges.append(challenge)
        return "attestation-token"
    }
}

final class FakeDeviceRegistration: DeviceRegistrationProviding {
    func registration(attestationToken: String) throws -> [String: Any] {
        ["name": "Test device", "platform": "ios", "attestationToken": attestationToken]
    }
}

final class AuthStubURLProtocol: URLProtocol {
    struct Response {
        let status: Int
        let body: Data
    }

    static var responder: ((URLRequest) throws -> Response) = { _ in
        Response(status: 500, body: Data())
    }
    static var requests: [URLRequest] = []
    static let lock = NSLock()

    override class func canInit(with request: URLRequest) -> Bool {
        true
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        Self.lock.lock()
        Self.requests.append(request)
        let responder = Self.responder
        Self.lock.unlock()
        do {
            let response = try responder(request)
            let http = HTTPURLResponse(
                url: request.url!,
                statusCode: response.status,
                httpVersion: nil,
                headerFields: ["Content-Type": "application/json"]
            )!
            client?.urlProtocol(self, didReceive: http, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: response.body)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}

final class AuthClientTests: XCTestCase {
    private var store: InMemoryAuthTokenStore!
    private var attestation: FakeAttestationProvider!
    private var clock = Date(timeIntervalSince1970: 1_900_000_000)

    override func setUp() {
        super.setUp()
        store = InMemoryAuthTokenStore()
        attestation = FakeAttestationProvider()
        AuthStubURLProtocol.requests = []
        clock = Date(timeIntervalSince1970: 1_900_000_000)
    }

    private func makeAuth() -> TesseraAuthClient {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [AuthStubURLProtocol.self]
        let session = URLSession(configuration: configuration)
        let baseURL = URL(string: "https://auth.test")!
        return TesseraAuthClient(
            baseURL: baseURL,
            session: session,
            dpopKey: DPoPKey(softwareKey: P256.Signing.PrivateKey()),
            tokenStore: store,
            deviceRegistration: FakeDeviceRegistration(),
            attestationProvider: attestation,
            now: { [weak self] in self?.clock ?? Date() }
        )
    }

    private func response(_ json: [String: Any], status: Int = 200) -> AuthStubURLProtocol.Response {
        AuthStubURLProtocol.Response(
            status: status,
            body: try! JSONSerialization.data(withJSONObject: json)
        )
    }

    private let tokenJSON: [String: Any] = [
        "access_token": "access-1",
        "refresh_token": "refresh-1",
        "expires_in": 600,
        "token_type": "DPoP",
        "device_status": "active",
    ]

    func testStartSmsParsesChallengeAndDoesNotAttachAuthorization() async throws {
        AuthStubURLProtocol.responder = { _ in
            self.response(["challenge_id": "challenge-1", "expires_in": 300])
        }
        let auth = makeAuth()
        let start = try await auth.startSms(phone: "+79990000000")
        XCTAssertEqual(start.challengeId, "challenge-1")
        XCTAssertEqual(start.expiresIn, 300)
        let request = try XCTUnwrap(AuthStubURLProtocol.requests.first)
        XCTAssertEqual(request.url?.path, "/v1/registration/sms/start")
        XCTAssertNil(request.value(forHTTPHeaderField: "Authorization"))
        let body = try JSONSerialization.jsonObject(
            with: XCTUnwrap(request.httpBody)
        ) as! [String: Any]
        XCTAssertEqual(body["phone"] as? String, "+79990000000")
    }

    func testCompleteRegistrationUsesAttestationAndStoresTokens() async throws {
        AuthStubURLProtocol.responder = { _ in
            self.response(self.tokenJSON, status: 201)
        }
        let auth = makeAuth()
        let tokens = try await auth.completeRegistration(ticket: "ticket-1")
        XCTAssertEqual(tokens.accessToken, "access-1")
        XCTAssertEqual(tokens.refreshToken, "refresh-1")
        XCTAssertEqual(tokens.expiresAt, clock.addingTimeInterval(600))
        XCTAssertEqual(attestation.challenges, ["ticket-1"])
        XCTAssertEqual(try store.load()?.accessToken, "access-1")

        let request = try XCTUnwrap(AuthStubURLProtocol.requests.first)
        XCTAssertEqual(request.url?.path, "/v1/registration/complete")
        let body = try JSONSerialization.jsonObject(
            with: XCTUnwrap(request.httpBody)
        ) as! [String: Any]
        XCTAssertEqual(body["ticket"] as? String, "ticket-1")
        let device = try XCTUnwrap(body["device"] as? [String: Any])
        XCTAssertEqual(device["attestationToken"] as? String, "attestation-token")
        XCTAssertEqual(device["platform"] as? String, "ios")
    }

    func testExpiredAccessTokenRefreshesWithDpopOnly() async throws {
        try store.save(
            TokenBundle(
                accessToken: "old-access",
                refreshToken: "refresh-1",
                expiresAt: clock.addingTimeInterval(-1)
            )
        )
        AuthStubURLProtocol.responder = { _ in self.response(self.tokenJSON) }
        let auth = makeAuth()
        let access = try await auth.accessToken()
        XCTAssertEqual(access, "access-1")
        XCTAssertEqual(try store.load()?.refreshToken, "refresh-1")

        let request = try XCTUnwrap(AuthStubURLProtocol.requests.first)
        XCTAssertEqual(request.url?.path, "/v1/auth/token/refresh")
        XCTAssertNil(request.value(forHTTPHeaderField: "Authorization"))
        XCTAssertNotNil(request.value(forHTTPHeaderField: "DPoP"))
        let body = try JSONSerialization.jsonObject(
            with: XCTUnwrap(request.httpBody)
        ) as! [String: Any]
        XCTAssertEqual(body["refresh_token"] as? String, "refresh-1")
    }

    func testPushTokenRegistrationAndDeletion() async throws {
        try store.save(
            TokenBundle(
                accessToken: "access-1",
                refreshToken: "refresh-1",
                expiresAt: clock.addingTimeInterval(600)
            )
        )
        AuthStubURLProtocol.responder = { _ in
            self.response(["id": "push-1", "provider": "apns"])
        }
        let auth = makeAuth()
        let registration = try await auth.registerPushToken(provider: "apns", token: "hex-token")
        XCTAssertEqual(registration.id, "push-1")
        XCTAssertEqual(registration.provider, "apns")
        let registrationRequest = try XCTUnwrap(AuthStubURLProtocol.requests.first)
        XCTAssertEqual(registrationRequest.url?.path, "/v1/push-tokens")
        XCTAssertEqual(registrationRequest.httpMethod, "POST")
        XCTAssertEqual(
            registrationRequest.value(forHTTPHeaderField: "Authorization"),
            "DPoP access-1"
        )
        let body = try JSONSerialization.jsonObject(
            with: XCTUnwrap(registrationRequest.httpBody)
        ) as! [String: Any]
        XCTAssertEqual(body["provider"] as? String, "apns")
        XCTAssertEqual(body["token"] as? String, "hex-token")

        AuthStubURLProtocol.responder = { _ in
            AuthStubURLProtocol.Response(status: 204, body: Data())
        }
        try await auth.deletePushToken()
        let deleteRequest = try XCTUnwrap(AuthStubURLProtocol.requests.last)
        XCTAssertEqual(deleteRequest.url?.path, "/v1/push-tokens")
        XCTAssertEqual(deleteRequest.httpMethod, "DELETE")
    }

    func testRecoveryStartClaimAndRequestList() async throws {
        AuthStubURLProtocol.responder = { _ in
            self.response([
                "request_id": "recovery-1",
                "claim_secret": "claim-secret",
                "not_before": "2030-01-03T00:00:00.000Z",
                "expires_at": "2030-01-04T00:00:00.000Z",
            ])
        }
        let auth = makeAuth()
        let start = try await auth.startRecovery(phone: "+79990000000", codes: ["a", "b"])
        XCTAssertEqual(start.requestId, "recovery-1")
        XCTAssertEqual(start.claimSecret, "claim-secret")
        let startRequest = try XCTUnwrap(AuthStubURLProtocol.requests.first)
        XCTAssertEqual(startRequest.url?.path, "/v1/auth/recovery/start")
        let startBody = try JSONSerialization.jsonObject(
            with: XCTUnwrap(startRequest.httpBody)
        ) as! [String: Any]
        XCTAssertEqual(startBody["phone"] as? String, "+79990000000")
        XCTAssertEqual(startBody["codes"] as? [String], ["a", "b"])

        AuthStubURLProtocol.responder = { _ in
            self.response(["ticket": "recovery-ticket"])
        }
        let ticket = try await auth.claimRecovery(
            requestId: "recovery-1",
            claimSecret: "claim-secret"
        )
        XCTAssertEqual(ticket, "recovery-ticket")

        try store.save(
            TokenBundle(
                accessToken: "access-1",
                refreshToken: "refresh-1",
                expiresAt: clock.addingTimeInterval(600)
            )
        )
        AuthStubURLProtocol.responder = { _ in
            self.response([
                "items": [[
                    "request_id": "recovery-1",
                    "requested_at": "2030-01-01T00:00:00.000Z",
                    "not_before": "2030-01-03T00:00:00.000Z",
                    "expires_at": "2030-01-04T00:00:00.000Z",
                ]],
            ])
        }
        let requests = try await auth.listRecoveryRequests()
        XCTAssertEqual(requests.count, 1)
        XCTAssertEqual(requests.first?.requestId, "recovery-1")
    }

    func testRotateRecoveryCodesSendsHashesAndStepUpToken() async throws {
        try store.save(
            TokenBundle(
                accessToken: "access-1",
                refreshToken: "refresh-1",
                expiresAt: clock.addingTimeInterval(600)
            )
        )
        AuthStubURLProtocol.responder = { _ in self.response(["count": 10]) }
        let auth = makeAuth()
        let hashes = (0..<10).map { "$argon2id$v=19$m=65536,t=3,p=1$hash-\($0)" }
        let count = try await auth.rotateRecoveryCodes(
            hashes: hashes,
            stepUpToken: "step-up-1"
        )
        XCTAssertEqual(count, 10)

        let request = try XCTUnwrap(AuthStubURLProtocol.requests.first)
        XCTAssertEqual(request.url?.path, "/v1/account/recovery-codes/rotate")
        XCTAssertEqual(request.httpMethod, "POST")
        XCTAssertEqual(
            request.value(forHTTPHeaderField: "Authorization"),
            "DPoP access-1"
        )
        let body = try JSONSerialization.jsonObject(
            with: XCTUnwrap(request.httpBody)
        ) as! [String: Any]
        XCTAssertEqual(body["step_up_token"] as? String, "step-up-1")
        XCTAssertEqual(body["code_hashes"] as? [String], hashes)
    }

    func testResetTotpSendsSecretCodeAndStepUpToken() async throws {
        try store.save(
            TokenBundle(
                accessToken: "access-1",
                refreshToken: "refresh-1",
                expiresAt: clock.addingTimeInterval(600)
            )
        )
        AuthStubURLProtocol.responder = { _ in
            self.response(["confirmed": true])
        }
        let auth = makeAuth()
        try await auth.resetTotp(
            secretBase32: "JBSWY3DPEHPK3PXP",
            code: "123456",
            stepUpToken: "step-up-1"
        )

        let request = try XCTUnwrap(AuthStubURLProtocol.requests.first)
        XCTAssertEqual(request.url?.path, "/v1/account/totp/reset")
        XCTAssertEqual(request.httpMethod, "POST")
        XCTAssertEqual(
            request.value(forHTTPHeaderField: "Authorization"),
            "DPoP access-1"
        )
        let body = try JSONSerialization.jsonObject(
            with: XCTUnwrap(request.httpBody)
        ) as! [String: Any]
        XCTAssertEqual(body["secret_base32"] as? String, "JBSWY3DPEHPK3PXP")
        XCTAssertEqual(body["code"] as? String, "123456")
        XCTAssertEqual(body["step_up_token"] as? String, "step-up-1")
    }

    func testBeginAddPasskeySendsStepUpToken() async throws {
        try store.save(
            TokenBundle(
                accessToken: "access-1",
                refreshToken: "refresh-1",
                expiresAt: clock.addingTimeInterval(600)
            )
        )
        AuthStubURLProtocol.responder = { _ in
            self.response([
                "flow_id": "flow-1",
                "options": ["challenge": "challenge-1"],
            ])
        }
        let auth = makeAuth()
        let options = try await auth.beginAddPasskey(stepUpToken: "step-up-1")
        XCTAssertEqual(options.flowId, "flow-1")

        let request = try XCTUnwrap(AuthStubURLProtocol.requests.first)
        XCTAssertEqual(request.url?.path, "/v1/account/passkeys/begin")
        XCTAssertEqual(request.httpMethod, "POST")
        XCTAssertEqual(
            request.value(forHTTPHeaderField: "Authorization"),
            "DPoP access-1"
        )
        let body = try JSONSerialization.jsonObject(
            with: XCTUnwrap(request.httpBody)
        ) as! [String: Any]
        XCTAssertEqual(body["step_up_token"] as? String, "step-up-1")
    }

    func testCompleteAddPasskeySendsWebAuthnResponse() async throws {
        try store.save(
            TokenBundle(
                accessToken: "access-1",
                refreshToken: "refresh-1",
                expiresAt: clock.addingTimeInterval(600)
            )
        )
        AuthStubURLProtocol.responder = { _ in
            self.response(["credential_id": "cred-2", "verified": true])
        }
        let auth = makeAuth()
        let result = try await auth.completeAddPasskey(
            flowId: "flow-1",
            responseJson: #"{"id":"cred-2","type":"public-key"}"#
        )
        XCTAssertEqual(result.credentialId, "cred-2")
        XCTAssertTrue(result.verified)

        let request = try XCTUnwrap(AuthStubURLProtocol.requests.first)
        XCTAssertEqual(request.url?.path, "/v1/account/passkeys/complete")
        XCTAssertEqual(request.httpMethod, "POST")
        let body = try JSONSerialization.jsonObject(
            with: XCTUnwrap(request.httpBody)
        ) as! [String: Any]
        XCTAssertEqual(body["flow_id"] as? String, "flow-1")
        XCTAssertEqual((body["response"] as? [String: Any])?["id"] as? String, "cred-2")
    }

    func testListPasskeysParsesMetadata() async throws {
        try store.save(
            TokenBundle(
                accessToken: "access-1",
                refreshToken: "refresh-1",
                expiresAt: clock.addingTimeInterval(600)
            )
        )
        AuthStubURLProtocol.responder = { _ in
            self.response([
                "passkeys": [
                    [
                        "id": "passkey-1",
                        "label": "iPhone",
                        "created_at": "2026-12-31T00:00:00.000Z",
                        "last_used_at": NSNull(),
                        "backed_up": true,
                        "device_type": "multiDevice",
                        "transports": ["internal"],
                    ],
                ],
            ])
        }
        let auth = makeAuth()
        let passkeys = try await auth.listPasskeys()
        XCTAssertEqual(passkeys.count, 1)
        XCTAssertEqual(passkeys[0].id, "passkey-1")
        XCTAssertEqual(passkeys[0].label, "iPhone")
        XCTAssertTrue(passkeys[0].backedUp == true)
        XCTAssertEqual(passkeys[0].transports, ["internal"])
    }

    func testRenamePasskeySendsLabel() async throws {
        try store.save(
            TokenBundle(
                accessToken: "access-1",
                refreshToken: "refresh-1",
                expiresAt: clock.addingTimeInterval(600)
            )
        )
        AuthStubURLProtocol.responder = { _ in
            self.response(["status": "renamed"])
        }
        let auth = makeAuth()
        try await auth.renamePasskey(id: "passkey-1", label: "iPhone")

        let request = try XCTUnwrap(AuthStubURLProtocol.requests.first)
        XCTAssertEqual(request.url?.path, "/v1/account/passkeys/passkey-1")
        XCTAssertEqual(request.httpMethod, "PATCH")
        let body = try JSONSerialization.jsonObject(
            with: XCTUnwrap(request.httpBody)
        ) as! [String: Any]
        XCTAssertEqual(body["label"] as? String, "iPhone")
    }

    func testRemovePasskeySendsStepUpToken() async throws {
        try store.save(
            TokenBundle(
                accessToken: "access-1",
                refreshToken: "refresh-1",
                expiresAt: clock.addingTimeInterval(600)
            )
        )
        AuthStubURLProtocol.responder = { _ in
            self.response(["status": "removed"])
        }
        let auth = makeAuth()
        try await auth.removePasskey(id: "passkey-1", stepUpToken: "step-up-1")

        let request = try XCTUnwrap(AuthStubURLProtocol.requests.first)
        XCTAssertEqual(request.url?.path, "/v1/account/passkeys/passkey-1")
        XCTAssertEqual(request.httpMethod, "DELETE")
        XCTAssertEqual(
            request.value(forHTTPHeaderField: "Authorization"),
            "DPoP access-1"
        )
        let body = try JSONSerialization.jsonObject(
            with: XCTUnwrap(request.httpBody)
        ) as! [String: Any]
        XCTAssertEqual(body["step_up_token"] as? String, "step-up-1")
    }

    func testRenameDeviceSendsNameAndDpopAuth() async throws {
        try store.save(
            TokenBundle(
                accessToken: "access-1",
                refreshToken: "refresh-1",
                expiresAt: clock.addingTimeInterval(600)
            )
        )
        AuthStubURLProtocol.responder = { _ in
            self.response(["status": "renamed"])
        }
        let auth = makeAuth()
        try await auth.renameDevice(id: "device-1", name: "My phone")

        let request = try XCTUnwrap(AuthStubURLProtocol.requests.first)
        XCTAssertEqual(request.url?.path, "/v1/devices/device-1")
        XCTAssertEqual(request.httpMethod, "PATCH")
        XCTAssertEqual(
            request.value(forHTTPHeaderField: "Authorization"),
            "DPoP access-1"
        )
        let body = try JSONSerialization.jsonObject(
            with: XCTUnwrap(request.httpBody)
        ) as! [String: Any]
        XCTAssertEqual(body["name"] as? String, "My phone")
    }

    func testListDevicesIsDpopAuthenticated() async throws {
        try store.save(
            TokenBundle(
                accessToken: "access-1",
                refreshToken: "refresh-1",
                expiresAt: clock.addingTimeInterval(600)
            )
        )
        AuthStubURLProtocol.responder = { _ in
            self.response([
                "items": [[
                    "id": "device-1",
                    "routing_id": "routing-1",
                    "signal_device_id": 2,
                    "platform": "ios",
                    "status": "active",
                    "current": true,
                ]],
            ])
        }
        let auth = makeAuth()
        let devices = try await auth.listDevices()
        XCTAssertEqual(devices.count, 1)
        XCTAssertEqual(devices.first?.signalDeviceId, 2)
        let request = try XCTUnwrap(AuthStubURLProtocol.requests.first)
        XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "DPoP access-1")
        XCTAssertNotNil(request.value(forHTTPHeaderField: "DPoP"))
    }
}

final class AuthCryptoTests: XCTestCase {
    func testBase32AndTotpRfcVector() throws {
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        XCTAssertEqual(
            try TotpGenerator.code(
                secretBase32: secret,
                at: Date(timeIntervalSince1970: 59)
            ),
            "287082"
        )
        XCTAssertEqual(Base32.encode(Data("12345678901234567890".utf8)), secret)
        XCTAssertEqual(
            try Base32.decode(secret),
            Data("12345678901234567890".utf8)
        )
        XCTAssertEqual(TotpGenerator.generateSecret().count, 32)
    }

    func testArgon2idReferenceHashAndVerification() throws {
        let salt = Data(repeating: 7, count: 16)
        let encoded = try Argon2id.hash("recovery-code", salt: salt)
        XCTAssertTrue(encoded.hasPrefix("$argon2id$v=19$m=65536,t=3,p=1$"))
        XCTAssertTrue(Argon2id.verify("recovery-code", encoded: encoded))
        XCTAssertFalse(Argon2id.verify("wrong-code", encoded: encoded))
    }

    func testRecoveryCodesGenerateTenUniqueHashes() throws {
        let set = try RecoveryCodes.generate()
        XCTAssertEqual(set.codes.count, 10)
        XCTAssertEqual(Set(set.codes).count, 10)
        XCTAssertEqual(set.hashes.count, 10)
        XCTAssertTrue(set.hashes.allSatisfy { $0.hasPrefix("$argon2id$") })
        XCTAssertTrue(Argon2id.verify(set.codes[0], encoded: set.hashes[0]))
    }
}
