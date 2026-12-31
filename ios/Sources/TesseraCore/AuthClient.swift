import Foundation

/// Auth-core client: SMS onboarding, passkey registration/login, TOTP,
/// recovery-code enrollment, device approval and token refresh. It does not
/// contain UI, WebAuthn ceremony, recovery flows or push registration; those
/// are separate layers.
public actor TesseraAuthClient: RelayTokenProvider, PreKeyDirectory {
    private enum ProofMode {
        case none
        case access(String)
        case refresh
    }

    private let baseURL: URL
    private let session: URLSession
    private let dpopKey: DPoPKey
    private let tokenStore: any AuthTokenStore
    private let deviceRegistration: any DeviceRegistrationProviding
    private let attestationProvider: any AttestationProvider
    private let now: () -> Date
    private let tokenSkew: TimeInterval = 30
    private var refreshInFlight: Task<AuthTokens, Error>?

    public init(
        baseURL: URL,
        session: URLSession,
        dpopKey: DPoPKey,
        tokenStore: any AuthTokenStore,
        deviceRegistration: any DeviceRegistrationProviding,
        attestationProvider: any AttestationProvider,
        now: @escaping () -> Date = Date.init
    ) {
        self.baseURL = baseURL
        self.session = session
        self.dpopKey = dpopKey
        self.tokenStore = tokenStore
        self.deviceRegistration = deviceRegistration
        self.attestationProvider = attestationProvider
        self.now = now
    }

    // MARK: - Tokens

    public func accessToken() async throws -> String {
        guard let stored = try tokenStore.load() else {
            throw TesseraError.unauthenticated("no token bundle")
        }
        if stored.expiresAt.timeIntervalSince(now()) > tokenSkew {
            return stored.accessToken
        }
        return try await refresh().accessToken
    }

    public func refresh() async throws -> AuthTokens {
        if let inFlight = refreshInFlight {
            return try await inFlight.value
        }
        let task = Task { try await self.refreshLocked() }
        refreshInFlight = task
        defer { refreshInFlight = nil }
        return try await task.value
    }

    private func refreshLocked() async throws -> AuthTokens {
        guard let stored = try tokenStore.load() else {
            throw TesseraError.unauthenticated("no token bundle")
        }
        do {
            let json = try await request(
                "POST",
                "/v1/auth/token/refresh",
                body: ["refresh_token": stored.refreshToken],
                proof: .refresh
            )
            return try parseTokens(json)
        } catch let error as AuthApiError where error.status == 401 {
            try tokenStore.clear()
            throw error
        }
    }

    // MARK: - Registration

    public func startSms(phone: String) async throws -> SmsStart {
        let json = try await request(
            "POST",
            "/v1/registration/sms/start",
            body: ["phone": phone],
            proof: .none
        )
        return SmsStart(
            challengeId: try requireString(json, "challenge_id"),
            expiresIn: intValue(json["expires_in"]) ?? 0
        )
    }

    public func verifySms(challengeId: String, code: String) async throws -> SmsVerify {
        let json = try await request(
            "POST",
            "/v1/registration/sms/verify",
            body: ["challenge_id": challengeId, "code": code],
            proof: .none
        )
        return SmsVerify(
            mode: try requireString(json, "mode"),
            ticket: json["ticket"] as? String
        )
    }

    public func beginPasskeyRegistration(ticket: String) async throws -> PasskeyOptions {
        let json = try await request(
            "POST",
            "/v1/auth/webauthn/register/begin",
            body: ["ticket": ticket],
            proof: .none
        )
        return try parsePasskeyOptions(json)
    }

    public func completePasskeyRegistration(
        flowId: String,
        responseJson: String
    ) async throws -> PasskeyRegistrationComplete {
        let json = try await request(
            "POST",
            "/v1/auth/webauthn/register/complete",
            body: [
                "flow_id": flowId,
                "response": try parseJSONObject(responseJson),
            ],
            proof: .none
        )
        return PasskeyRegistrationComplete(
            credentialId: try requireString(json, "credential_id"),
            verified: json["verified"] as? Bool ?? false
        )
    }

    public func beginAddPasskey(stepUpToken: String) async throws -> PasskeyOptions {
        let json = try await authenticated(
            "POST",
            "/v1/account/passkeys/begin",
            body: ["step_up_token": stepUpToken]
        )
        return try parsePasskeyOptions(json)
    }

    public func completeAddPasskey(
        flowId: String,
        responseJson: String
    ) async throws -> PasskeyRegistrationComplete {
        let json = try await authenticated(
            "POST",
            "/v1/account/passkeys/complete",
            body: [
                "flow_id": flowId,
                "response": try parseJSONObject(responseJson),
            ]
        )
        return PasskeyRegistrationComplete(
            credentialId: try requireString(json, "credential_id"),
            verified: json["verified"] as? Bool ?? false
        )
    }

    public func enrollTotp(ticket: String, secretBase32: String) async throws -> TotpEnrollment {
        let json = try await request(
            "POST",
            "/v1/auth/totp/enroll",
            body: ["ticket": ticket, "secret_base32": secretBase32],
            proof: .none
        )
        return TotpEnrollment(confirmed: json["confirmed"] as? Bool ?? false)
    }

    public func confirmTotp(ticket: String, code: String) async throws -> TotpEnrollment {
        let json = try await request(
            "POST",
            "/v1/auth/totp/confirm",
            body: ["ticket": ticket, "code": code],
            proof: .none
        )
        return TotpEnrollment(confirmed: json["confirmed"] as? Bool ?? false)
    }

    public func storeRecoveryCodes(ticket: String, hashes: [String]) async throws -> Int {
        let json = try await request(
            "POST",
            "/v1/auth/recovery-codes",
            body: ["ticket": ticket, "code_hashes": hashes],
            proof: .none
        )
        return intValue(json["count"]) ?? 0
    }

    public func completeRegistration(
        ticket: String,
        recoveryConfirmed: Bool = true
    ) async throws -> AuthTokens {
        let device = try await devicePayload(ticket: ticket)
        let json = try await request(
            "POST",
            "/v1/registration/complete",
            body: [
                "ticket": ticket,
                "device": device,
                "recovery_confirmed": recoveryConfirmed,
            ],
            proof: .none
        )
        return try parseTokens(json)
    }

    // MARK: - Login and new-device flow

    public func beginPasskeyLogin() async throws -> PasskeyOptions {
        let json = try await request(
            "POST",
            "/v1/auth/webauthn/login/options",
            proof: .none
        )
        return try parsePasskeyOptions(json)
    }

    public func completePasskeyLogin(
        flowId: String,
        responseJson: String
    ) async throws -> PasskeyLoginResult {
        let json = try await request(
            "POST",
            "/v1/auth/webauthn/login/verify",
            body: [
                "flow_id": flowId,
                "response": try parseJSONObject(responseJson),
            ],
            proof: .none
        )
        return PasskeyLoginResult(
            ticket: try requireString(json, "ticket"),
            suggestedSignalDeviceId: try requireInt(json, "suggested_signal_device_id")
        )
    }

    public func verifyLoginTotp(ticket: String, code: String) async throws -> AuthTokens {
        let device = try await devicePayload(ticket: ticket)
        let json = try await request(
            "POST",
            "/v1/auth/totp/verify",
            body: ["ticket": ticket, "code": code, "device": device],
            proof: .none
        )
        return try parseTokens(json)
    }

    // MARK: - Push token

    public func registerPushToken(
        provider: String,
        token: String
    ) async throws -> PushTokenRegistration {
        guard !token.isEmpty, token.count <= 4096 else {
            throw TesseraError.invalidInput("invalid push token")
        }
        let json = try await authenticated(
            "POST",
            "/v1/push-tokens",
            body: ["provider": provider, "token": token]
        )
        return PushTokenRegistration(
            id: try requireString(json, "id"),
            provider: try requireString(json, "provider")
        )
    }

    public func deletePushToken() async throws {
        _ = try await authenticated("DELETE", "/v1/push-tokens")
    }

    // MARK: - Recovery

    public func startRecovery(
        phone: String,
        codes: [String]
    ) async throws -> RecoveryStart {
        let json = try await request(
            "POST",
            "/v1/auth/recovery/start",
            body: ["phone": phone, "codes": codes],
            proof: .none
        )
        return RecoveryStart(
            requestId: try requireString(json, "request_id"),
            claimSecret: try requireString(json, "claim_secret"),
            notBefore: try requireString(json, "not_before"),
            expiresAt: try requireString(json, "expires_at")
        )
    }

    public func recoverPasskeyWithTotp(
        phone: String,
        totpCode: String,
        recoveryCode: String
    ) async throws -> String {
        let json = try await request(
            "POST",
            "/v1/auth/recovery/passkey",
            body: [
                "phone": phone,
                "totp_code": totpCode,
                "recovery_code": recoveryCode,
            ],
            proof: .none
        )
        return try requireString(json, "ticket")
    }

    public func recoverTotpWithPasskey(
        loginTicket: String,
        recoveryCode: String
    ) async throws -> String {
        let json = try await request(
            "POST",
            "/v1/auth/recovery/totp",
            body: ["ticket": loginTicket, "recovery_code": recoveryCode],
            proof: .none
        )
        return try requireString(json, "ticket")
    }

    public func startRecoverySms(
        loginTicket: String,
        phone: String
    ) async throws -> SmsStart {
        let json = try await request(
            "POST",
            "/v1/auth/recovery/sms/start",
            body: ["ticket": loginTicket, "phone": phone],
            proof: .none
        )
        return SmsStart(
            challengeId: try requireString(json, "challenge_id"),
            expiresIn: intValue(json["expires_in"]) ?? 0
        )
    }

    public func verifyRecoverySms(
        loginTicket: String,
        phone: String,
        challengeId: String,
        code: String
    ) async throws -> String {
        let json = try await request(
            "POST",
            "/v1/auth/recovery/sms/verify",
            body: [
                "ticket": loginTicket,
                "phone": phone,
                "challenge_id": challengeId,
                "code": code,
            ],
            proof: .none
        )
        return try requireString(json, "ticket")
    }

    public func startRecoveryPasskeySms(
        phone: String,
        totpCode: String
    ) async throws -> SmsStart {
        let json = try await request(
            "POST",
            "/v1/auth/recovery/passkey/sms/start",
            body: ["phone": phone, "totp_code": totpCode],
            proof: .none
        )
        return SmsStart(
            challengeId: try requireString(json, "challenge_id"),
            expiresIn: intValue(json["expires_in"]) ?? 0
        )
    }

    public func verifyRecoveryPasskeySms(
        phone: String,
        challengeId: String,
        code: String
    ) async throws -> String {
        let json = try await request(
            "POST",
            "/v1/auth/recovery/passkey/sms/verify",
            body: ["phone": phone, "challenge_id": challengeId, "code": code],
            proof: .none
        )
        return try requireString(json, "ticket")
    }

    public func claimRecovery(
        requestId: String,
        claimSecret: String
    ) async throws -> String {
        let json = try await request(
            "POST",
            "/v1/auth/recovery/claim",
            body: ["request_id": requestId, "claim_secret": claimSecret],
            proof: .none
        )
        return try requireString(json, "ticket")
    }

    public func cancelRecovery(requestId: String) async throws {
        _ = try await authenticated(
            "POST",
            "/v1/auth/recovery/cancel",
            body: ["request_id": requestId]
        )
    }

    public func listRecoveryRequests() async throws -> [RecoveryRequest] {
        let json = try await authenticated("GET", "/v1/auth/recovery/requests")
        guard let items = json["items"] as? [[String: Any]] else {
            throw TesseraError.relay("missing recovery items")
        }
        return try items.map { item in
            RecoveryRequest(
                requestId: try requireString(item, "request_id"),
                requestedAt: try requireString(item, "requested_at"),
                notBefore: try requireString(item, "not_before"),
                expiresAt: try requireString(item, "expires_at")
            )
        }
    }

    // MARK: - Authenticated devices and step-up

    public func listDevices() async throws -> [DeviceView] {
        let json = try await authenticated("GET", "/v1/devices")
        guard let items = json["items"] as? [[String: Any]] else {
            throw TesseraError.relay("missing devices items")
        }
        return try items.map { item in
            DeviceView(
                id: try requireString(item, "id"),
                routingId: try requireString(item, "routing_id"),
                signalDeviceId: try requireInt(item, "signal_device_id"),
                platform: try requireString(item, "platform"),
                status: try requireString(item, "status"),
                deviceName: item["device_name"] as? String,
                createdAt: item["created_at"] as? String,
                trustedAt: item["trusted_at"] as? String,
                lastSeenAt: item["last_seen_at"] as? String,
                current: item["current"] as? Bool ?? false
            )
        }
    }

    public func approveDevice(id: String, stepUpToken: String) async throws {
        _ = try await authenticated(
            "POST",
            "/v1/devices/\(id)/approve",
            body: ["step_up_token": stepUpToken]
        )
    }

    public func revokeDevice(id: String, stepUpToken: String) async throws {
        _ = try await authenticated(
            "POST",
            "/v1/devices/\(id)/revoke",
            body: ["step_up_token": stepUpToken]
        )
    }

    public func revokeAllDevices(
        stepUpToken: String,
        keepCurrent: Bool = true
    ) async throws -> Int {
        let json = try await authenticated(
            "POST",
            "/v1/devices/revoke-all",
            body: ["step_up_token": stepUpToken, "keep_current": keepCurrent]
        )
        if !keepCurrent {
            try tokenStore.clear()
        }
        return intValue(json["revoked"]) ?? 0
    }

    public func listPasskeys() async throws -> [PasskeyView] {
        let json = try await authenticated("GET", "/v1/account/passkeys")
        guard let items = json["passkeys"] as? [[String: Any]] else {
            throw TesseraError.relay("missing passkeys")
        }
        return try items.map { item in
            PasskeyView(
                id: try requireString(item, "id"),
                createdAt: item["created_at"] as? String,
                lastUsedAt: item["last_used_at"] as? String,
                backedUp: item["backed_up"] as? Bool,
                deviceType: item["device_type"] as? String,
                transports: item["transports"] as? [String] ?? [],
                label: item["label"] as? String
            )
        }
    }

    public func renamePasskey(id: String, label: String) async throws {
        _ = try await authenticated(
            "PATCH",
            "/v1/account/passkeys/\(id)",
            body: ["label": label]
        )
    }

    public func removePasskey(id: String, stepUpToken: String) async throws {
        _ = try await authenticated(
            "DELETE",
            "/v1/account/passkeys/\(id)",
            body: ["step_up_token": stepUpToken]
        )
    }

    public func renameDevice(id: String, name: String) async throws {
        _ = try await authenticated(
            "PATCH",
            "/v1/devices/\(id)",
            body: ["name": name]
        )
    }

    public func resetTotp(
        secretBase32: String,
        code: String,
        stepUpToken: String
    ) async throws {
        _ = try await authenticated(
            "POST",
            "/v1/account/totp/reset",
            body: [
                "secret_base32": secretBase32,
                "code": code,
                "step_up_token": stepUpToken,
            ]
        )
    }

    public func rotateRecoveryCodes(hashes: [String], stepUpToken: String) async throws -> Int {
        let json = try await authenticated(
            "POST",
            "/v1/account/recovery-codes/rotate",
            body: ["code_hashes": hashes, "step_up_token": stepUpToken]
        )
        return intValue(json["count"]) ?? 0
    }

    public func beginStepUp(action: String) async throws -> PasskeyOptions {
        let json = try await authenticated(
            "POST",
            "/v1/auth/step-up/options",
            body: ["action": action]
        )
        return try parsePasskeyOptions(json)
    }

    public func verifyStepUp(
        flowId: String,
        webauthnResponseJson: String,
        totpCode: String
    ) async throws -> StepUpToken {
        let json = try await authenticated(
            "POST",
            "/v1/auth/step-up/verify",
            body: [
                "flow_id": flowId,
                "webauthn_response": try parseJSONObject(webauthnResponseJson),
                "totp_code": totpCode,
            ]
        )
        return StepUpToken(
            stepUpToken: try requireString(json, "step_up_token"),
            expiresAt: try requireString(json, "expires_at")
        )
    }

    public func logout() async throws {
        _ = try await authenticated("POST", "/v1/auth/logout")
        try tokenStore.clear()
    }

    public func deleteAccount(stepUpToken: String) async throws {
        _ = try await authenticated(
            "DELETE",
            "/v1/account",
            body: ["step_up_token": stepUpToken]
        )
        try tokenStore.clear()
    }

    // MARK: - Directory and prekeys

    public func accountId() throws -> String? {
        guard let stored = try tokenStore.load() else { return nil }
        let parts = stored.accessToken.split(separator: ".")
        guard parts.count == 3,
              let payload = try? Base64URL.decode(String(parts[1])),
              let json = try? JSONSerialization.jsonObject(with: payload) as? [String: Any] else {
            return nil
        }
        return json["sub"] as? String
    }

    public func getDeviceIdentity(_ deviceUuid: String) async throws -> DeviceIdentityView {
        let json = try await authenticated("GET", "/v1/devices/\(deviceUuid)/identity")
        return DeviceIdentityView(
            accountId: try requireString(json, "account_id"),
            deviceUuid: try requireString(json, "device_uuid"),
            routingId: try requireString(json, "routing_id"),
            signalDeviceId: try requireInt(json, "signal_device_id"),
            identityKey: try requireString(json, "identity_key")
        )
    }

    public func getPreKeyBundle(_ deviceUuid: String) async throws -> PreKeyBundleView {
        let json = try await authenticated("GET", "/v1/devices/\(deviceUuid)/bundle")
        return try parsePreKeyBundle(json)
    }

    public func resolvePreKeyBundle(_ routingId: String) async throws -> ResolvedPreKeyBundleView {
        let json = try await authenticated(
            "GET",
            "/v1/devices/resolve?routing_id=\(routingId)"
        )
        let devices: [ResolvedDeviceView]
        if let items = json["devices"] as? [[String: Any]] {
            devices = items.map { item in
                ResolvedDeviceView(
                    deviceUuid: item["device_uuid"] as? String ?? "",
                    routingId: item["routing_id"] as? String ?? "",
                    signalDeviceId: intValue(item["signal_device_id"]) ?? 0
                )
            }
        } else {
            devices = []
        }
        return ResolvedPreKeyBundleView(
            accountId: try requireString(json, "account_id"),
            deviceUuid: try requireString(json, "device_uuid"),
            routingId: try requireString(json, "routing_id"),
            bundle: try parsePreKeyBundle(json),
            devices: devices
        )
    }

    public func uploadPreKeys(
        deviceUuid: String,
        signedPreKeys: [DevicePublicPreKey],
        kyberPreKeys: [DevicePublicPreKey],
        oneTimePreKeys: [DevicePublicPreKey]
    ) async throws -> Int {
        func encode(_ keys: [DevicePublicPreKey], signature: Bool) -> [[String: Any]] {
            keys.map { key in
                var item: [String: Any] = ["id": key.id, "public_key": key.publicKey]
                if signature, let value = key.signature {
                    item["signature"] = value
                }
                return item
            }
        }
        var body: [String: Any] = [:]
        if !signedPreKeys.isEmpty {
            body["signed_prekeys"] = encode(signedPreKeys, signature: true)
        }
        if !kyberPreKeys.isEmpty {
            body["kyber_prekeys"] = encode(kyberPreKeys, signature: true)
        }
        if !oneTimePreKeys.isEmpty {
            body["one_time_prekeys"] = encode(oneTimePreKeys, signature: false)
        }
        let json = try await authenticated("POST", "/v1/devices/\(deviceUuid)/keys", body: body)
        return intValue(json["accepted"]) ?? 0
    }

    // MARK: - Platform helpers

    public func totpCode(
        secretBase32: String,
        at date: Date = Date()
    ) throws -> String {
        try TotpGenerator.code(secretBase32: secretBase32, at: date)
    }

    public func generateRecoveryCodes() throws -> RecoveryCodeSet {
        try RecoveryCodes.generate()
    }

    // MARK: - HTTP

    private func devicePayload(ticket: String) async throws -> [String: Any] {
        let attestation = try await attestationProvider.token(for: ticket)
        return try deviceRegistration.registration(attestationToken: attestation)
    }

    private func authenticated(
        _ method: String,
        _ path: String,
        body: [String: Any]? = nil
    ) async throws -> [String: Any] {
        let first = try await accessToken()
        do {
            return try await request(method, path, body: body, proof: .access(first))
        } catch let error as AuthApiError where error.status == 401 {
            let refreshed = try await refresh()
            do {
                return try await request(
                    method,
                    path,
                    body: body,
                    proof: .access(refreshed.accessToken)
                )
            } catch let error as AuthApiError where error.status == 401 {
                try tokenStore.clear()
                throw error
            }
        }
    }

    private func request(
        _ method: String,
        _ path: String,
        body: [String: Any]? = nil,
        proof: ProofMode
    ) async throws -> [String: Any] {
        guard let url = URL(string: path, relativeTo: baseURL)?.absoluteURL else {
            throw TesseraError.invalidConfiguration("invalid auth path")
        }
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        if let body {
            request.httpBody = try JSONSerialization.data(
                withJSONObject: body,
                options: [.sortedKeys]
            )
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        switch proof {
        case .none:
            break
        case .access(let token):
            request.setValue("DPoP \(token)", forHTTPHeaderField: "Authorization")
            request.setValue(
                try DPoPProof.create(
                    method: method,
                    url: url,
                    accessToken: token,
                    key: dpopKey,
                    now: now()
                ),
                forHTTPHeaderField: "DPoP"
            )
        case .refresh:
            request.setValue(
                try DPoPProof.create(
                    method: method,
                    url: url,
                    accessToken: nil,
                    key: dpopKey,
                    now: now()
                ),
                forHTTPHeaderField: "DPoP"
            )
        }
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw TesseraError.relay("non-HTTP auth response")
        }
        if !(200..<300).contains(http.statusCode) {
            let body = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
            let code = body?["error"] as? String ?? "http_\(http.statusCode)"
            let retryAfter = http.value(forHTTPHeaderField: "Retry-After").flatMap(Int.init)
            throw AuthApiError(
                status: http.statusCode,
                code: code,
                retryAfterSeconds: retryAfter
            )
        }
        if data.isEmpty { return [:] }
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw TesseraError.relay("invalid auth JSON")
        }
        return json
    }

    private func parseTokens(_ json: [String: Any]) throws -> AuthTokens {
        let access = try requireString(json, "access_token")
        let refresh = try requireString(json, "refresh_token")
        let expiresIn = try requireInt(json, "expires_in")
        let expiresAt = now().addingTimeInterval(TimeInterval(expiresIn))
        try tokenStore.save(
            TokenBundle(
                accessToken: access,
                refreshToken: refresh,
                expiresAt: expiresAt
            )
        )
        return AuthTokens(
            accessToken: access,
            refreshToken: refresh,
            expiresIn: expiresIn,
            expiresAt: expiresAt,
            tokenType: json["token_type"] as? String ?? "DPoP",
            deviceStatus: json["device_status"] as? String ?? "active",
            accountId: subject(of: access)
        )
    }

    private func subject(of token: String) -> String? {
        let parts = token.split(separator: ".")
        guard parts.count == 3,
              let payload = try? Base64URL.decode(String(parts[1])),
              let json = try? JSONSerialization.jsonObject(with: payload) as? [String: Any] else {
            return nil
        }
        return json["sub"] as? String
    }

    private func parsePreKeyBundle(_ json: [String: Any]) throws -> PreKeyBundleView {
        func preKey(_ value: Any?, signatureRequired: Bool) throws -> DevicePublicPreKey {
            guard let object = value as? [String: Any] else {
                throw TesseraError.relay("missing prekey")
            }
            var signature: String?
            if signatureRequired {
                signature = try requireString(object, "signature")
            }
            return DevicePublicPreKey(
                id: try requireInt(object, "id"),
                publicKey: try requireString(object, "public_key"),
                signature: signature
            )
        }
        let oneTime: DevicePublicPreKey? = (json["one_time_prekey"] as? [String: Any])
            .map { object in
                DevicePublicPreKey(
                    id: intValue(object["id"]) ?? 0,
                    publicKey: object["public_key"] as? String ?? ""
                )
            }
        return PreKeyBundleView(
            deviceId: try requireInt(json, "device_id"),
            registrationId: try requireInt(json, "registration_id"),
            identityKey: try requireString(json, "identity_key"),
            signedPreKey: try preKey(json["signed_prekey"], signatureRequired: true),
            kyberPreKey: try preKey(json["kyber_prekey"], signatureRequired: true),
            oneTimePreKey: oneTime
        )
    }

    private func parsePasskeyOptions(_ json: [String: Any]) throws -> PasskeyOptions {
        guard let options = json["options"] as? [String: Any] else {
            throw TesseraError.relay("missing WebAuthn options")
        }
        let data = try JSONSerialization.data(withJSONObject: options, options: [.sortedKeys])
        guard let optionsJson = String(data: data, encoding: .utf8) else {
            throw TesseraError.relay("invalid WebAuthn options")
        }
        return PasskeyOptions(
            flowId: try requireString(json, "flow_id"),
            optionsJson: optionsJson
        )
    }

    private func parseJSONObject(_ value: String) throws -> [String: Any] {
        guard let data = value.data(using: .utf8) else {
            throw TesseraError.invalidInput("invalid WebAuthn response JSON")
        }
        guard let parsed = try? JSONSerialization.jsonObject(with: data),
              let json = parsed as? [String: Any] else {
            throw TesseraError.invalidInput("invalid WebAuthn response JSON")
        }
        return json
    }

    private func requireString(_ json: [String: Any], _ key: String) throws -> String {
        guard let value = json[key] as? String, !value.isEmpty else {
            throw TesseraError.relay("missing \(key)")
        }
        return value
    }

    private func requireInt(_ json: [String: Any], _ key: String) throws -> Int {
        guard let value = intValue(json[key]) else {
            throw TesseraError.relay("missing \(key)")
        }
        return value
    }

    private func intValue(_ value: Any?) -> Int? {
        (value as? NSNumber)?.intValue
    }
}
