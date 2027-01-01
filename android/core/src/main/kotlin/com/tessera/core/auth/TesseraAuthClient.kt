package com.tessera.core.auth

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import okhttp3.ConnectionSpec
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.TlsVersion
import okhttp3.CertificatePinner
import org.json.JSONArray
import org.json.JSONObject
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.time.Clock
import java.time.Instant
import java.time.format.DateTimeParseException
import java.util.Base64

/**
 * Auth API client for server/src/identity/http.ts.
 *
 * The caller supplies a pinned OkHttpClient (see [TesseraAuthClientFactory] for
 * production pins). No logging interceptor is installed and no request/response
 * body, token, TOTP code, recovery code or WebAuthn payload is ever logged.
 * Passkey ceremony execution belongs to the UI/Credential Manager; this client
 * only exchanges the server-provided options and the resulting JSON.
 */
/** Platform Play Integrity (or test) attestation token source. */
fun interface AttestationProvider {
    suspend fun token(challenge: String): String?
}

class TesseraAuthClient(
    private val baseUrl: HttpUrl,
    private val httpClient: OkHttpClient,
    private val dpopProofFactory: DpopProofFactory,
    private val tokenStore: AuthTokenStore,
    private val clock: Clock = Clock.systemUTC(),
    private val attestationProvider: AttestationProvider = AttestationProvider { _ -> null },
) : RefreshingAccessTokenProvider, PreKeyDirectory, RemoteFederationTransport {
    private val refreshLock = Mutex()
    private val jsonMediaType = "application/json; charset=utf-8".toMediaType()

    init {
        require(baseUrl.query == null && baseUrl.fragment == null) {
            "auth base URL must not contain query or fragment"
        }
        require(
            baseUrl.isHttps ||
                baseUrl.host == "localhost" ||
                baseUrl.host == "127.0.0.1" ||
                baseUrl.host == "::1",
        ) {
            "auth base URL must use HTTPS (localhost is allowed for tests)"
        }
    }

    // ------------------------------------------------------------------
    // Token lifecycle
    // ------------------------------------------------------------------

    override suspend fun accessToken(): String {
        val stored = tokenStore.load()
            ?: throw AuthApiException(401, "not_authenticated")
        val now = clock.instant().epochSecond
        if (stored.expiresAtEpochSeconds > now + TOKEN_SKEW_SECONDS) {
            return stored.accessToken
        }
        return refreshLock.withLock {
            val current = tokenStore.load()
                ?: throw AuthApiException(401, "not_authenticated")
            if (current.expiresAtEpochSeconds > now + TOKEN_SKEW_SECONDS) {
                current.accessToken
            } else {
                refreshLocked().accessToken
            }
        }
    }

    /**
     * Force a refresh after a 401. If another caller already rotated the token,
     * reuse the newer access token rather than consuming the refresh family a
     * second time.
     */
    private suspend fun forceRefresh(failedAccessToken: String): String {
        return refreshLock.withLock {
            val current = tokenStore.load()
                ?: throw AuthApiException(401, "not_authenticated")
            val now = clock.instant().epochSecond
            if (current.accessToken != failedAccessToken &&
                current.expiresAtEpochSeconds > now + 5
            ) {
                current.accessToken
            } else {
                refreshLocked().accessToken
            }
        }
    }

    /** Public refresh entry point. Saves the rotated access/refresh pair. */
    suspend fun refresh(): AuthTokens = refreshLock.withLock { refreshLocked() }

    override suspend fun refreshAccessToken() {
        refresh()
    }

    private suspend fun refreshLocked(): AuthTokens {
        val stored = tokenStore.load()
            ?: throw AuthApiException(401, "not_authenticated")
        val body = JSONObject().put("refresh_token", stored.refreshToken)
        val raw = executeRaw(
            method = "POST",
            path = "/v1/auth/token/refresh",
            body = body,
            mode = AuthMode.REFRESH_PROOF,
            accessToken = null,
        )
        if (raw.code == 401) {
            tokenStore.clear()
            throw toException(raw)
        }
        return parseTokens(parseResponse(raw))
    }

    // ------------------------------------------------------------------
    // Registration
    // ------------------------------------------------------------------

    suspend fun startSms(phone: String): SmsStart {
        val json = parseResponse(
            executeRaw(
                "POST",
                "/v1/registration/sms/start",
                JSONObject().put("phone", phone),
                AuthMode.NONE,
            ),
        )
        return SmsStart(
            challengeId = requireString(json, "challenge_id"),
            expiresIn = json.optLong("expires_in"),
        )
    }

    suspend fun redeemInvite(code: String): String {
        val json = parseResponse(
            executeRaw(
                "POST",
                "/v1/registration/invite",
                JSONObject().put("code", code),
                AuthMode.NONE,
            ),
        )
        return requireString(json, "ticket")
    }

    suspend fun verifySms(challengeId: String, code: String): SmsVerify {
        val json = parseResponse(
            executeRaw(
                "POST",
                "/v1/registration/sms/verify",
                JSONObject().put("challenge_id", challengeId).put("code", code),
                AuthMode.NONE,
            ),
        )
        return SmsVerify(
            mode = requireString(json, "mode"),
            ticket = json.optStringOrNull("ticket"),
        )
    }

    suspend fun beginPasskeyRegistration(ticket: String): PasskeyOptions =
        parsePasskeyOptions(
            parseResponse(
                executeRaw(
                    "POST",
                    "/v1/auth/webauthn/register/begin",
                    JSONObject().put("ticket", ticket),
                    AuthMode.NONE,
                ),
            ),
        )

    suspend fun completePasskeyRegistration(
        flowId: String,
        responseJson: String,
    ): PasskeyRegistrationComplete {
        val json = parseResponse(
            executeRaw(
                "POST",
                "/v1/auth/webauthn/register/complete",
                JSONObject()
                    .put("flow_id", flowId)
                    .put("response", parseJsonObject(responseJson)),
                AuthMode.NONE,
            ),
        )
        return PasskeyRegistrationComplete(
            credentialId = requireString(json, "credential_id"),
            verified = json.optBoolean("verified", false),
        )
    }

    suspend fun enrollTotp(ticket: String, secretBase32: String): TotpEnrollment {
        val json = parseResponse(
            executeRaw(
                "POST",
                "/v1/auth/totp/enroll",
                JSONObject()
                    .put("ticket", ticket)
                    .put("secret_base32", secretBase32),
                AuthMode.NONE,
            ),
        )
        return TotpEnrollment(json.optBoolean("confirmed", false))
    }

    suspend fun confirmTotp(ticket: String, code: String): TotpEnrollment {
        val json = parseResponse(
            executeRaw(
                "POST",
                "/v1/auth/totp/confirm",
                JSONObject().put("ticket", ticket).put("code", code),
                AuthMode.NONE,
            ),
        )
        return TotpEnrollment(json.optBoolean("confirmed", false))
    }

    suspend fun storeRecoveryCodes(ticket: String, hashes: List<String>): Int {
        val array = JSONArray()
        hashes.forEach(array::put)
        val json = parseResponse(
            executeRaw(
                "POST",
                "/v1/auth/recovery-codes",
                JSONObject().put("ticket", ticket).put("code_hashes", array),
                AuthMode.NONE,
            ),
        )
        return json.optInt("count")
    }

    suspend fun renameDevice(id: String, name: String) {
        authenticated(
            "PATCH",
            "/v1/devices/$id",
            JSONObject().put("name", name),
        )
    }

    suspend fun resetTotp(secretBase32: String, code: String, stepUpToken: String) {
        authenticated(
            "POST",
            "/v1/account/totp/reset",
            JSONObject()
                .put("secret_base32", secretBase32)
                .put("code", code)
                .put("step_up_token", stepUpToken),
        )
    }

    suspend fun rotateRecoveryCodes(hashes: List<String>, stepUpToken: String): Int {
        val array = JSONArray()
        hashes.forEach(array::put)
        val json = authenticated(
            "POST",
            "/v1/account/recovery-codes/rotate",
            JSONObject()
                .put("code_hashes", array)
                .put("step_up_token", stepUpToken),
        )
        return json.optInt("count")
    }

    suspend fun completeRegistration(
        ticket: String,
        device: DeviceRegistrationInput,
        recoveryConfirmed: Boolean = true,
    ): AuthTokens {
        val json = parseResponse(
            executeRaw(
                "POST",
                "/v1/registration/complete",
                JSONObject()
                    .put("ticket", ticket)
                    .put("device", deviceJsonWithAttestation(device, ticket))
                    .put("recovery_confirmed", recoveryConfirmed),
                AuthMode.NONE,
            ),
        )
        return parseTokens(json)
    }

    // ------------------------------------------------------------------
    // Login and new-device flow
    // ------------------------------------------------------------------

    suspend fun beginPasskeyLogin(): PasskeyOptions = parsePasskeyOptions(
        parseResponse(
            executeRaw(
                "POST",
                "/v1/auth/webauthn/login/options",
                null,
                AuthMode.NONE,
            ),
        ),
    )

    suspend fun completePasskeyLogin(
        flowId: String,
        responseJson: String,
    ): PasskeyLoginResult {
        val json = parseResponse(
            executeRaw(
                "POST",
                "/v1/auth/webauthn/login/verify",
                JSONObject()
                    .put("flow_id", flowId)
                    .put("response", parseJsonObject(responseJson)),
                AuthMode.NONE,
            ),
        )
        return PasskeyLoginResult(
            ticket = requireString(json, "ticket"),
            suggestedSignalDeviceId = requireInt(json, "suggested_signal_device_id"),
        )
    }

    suspend fun verifyLoginTotp(
        ticket: String,
        code: String,
        device: DeviceRegistrationInput,
    ): AuthTokens {
        val json = parseResponse(
            executeRaw(
                "POST",
                "/v1/auth/totp/verify",
                JSONObject()
                    .put("ticket", ticket)
                    .put("code", code)
                    .put("device", deviceJsonWithAttestation(device, ticket)),
                AuthMode.NONE,
            ),
        )
        return parseTokens(json)
    }

    // ------------------------------------------------------------------
    // Authenticated device/security operations
    // ------------------------------------------------------------------

    suspend fun listPasskeys(): List<PasskeyView> {
        val json = authenticated("GET", "/v1/account/passkeys", null)
        val items = json.optJSONArray("passkeys")
            ?: throw AuthProtocolException("missing passkeys")
        return buildList {
            for (index in 0 until items.length()) {
                val item = items.optJSONObject(index)
                    ?: throw AuthProtocolException("invalid passkey item")
                val transportsJson = item.optJSONArray("transports")
                val transports = buildList {
                    if (transportsJson != null) {
                        for (i in 0 until transportsJson.length()) {
                            transportsJson.optString(i).takeIf { it.isNotEmpty() }?.let(::add)
                        }
                    }
                }
                add(
                    PasskeyView(
                        id = requireString(item, "id"),
                        createdAt = parseInstantOrNull(item.optStringOrNull("created_at")),
                        lastUsedAt = parseInstantOrNull(item.optStringOrNull("last_used_at")),
                        backedUp = if (item.isNull("backed_up")) null else item.optBoolean("backed_up"),
                        deviceType = item.optStringOrNull("device_type"),
                        transports = transports,
                        label = item.optStringOrNull("label"),
                    ),
                )
            }
        }
    }

    suspend fun renamePasskey(id: String, label: String) {
        authenticated(
            "PATCH",
            "/v1/account/passkeys/$id",
            JSONObject().put("label", label),
        )
    }

    suspend fun removePasskey(id: String, stepUpToken: String) {
        authenticated(
            "DELETE",
            "/v1/account/passkeys/$id",
            JSONObject().put("step_up_token", stepUpToken),
        )
    }

    suspend fun listDevices(): List<DeviceView> {
        val json = authenticated("GET", "/v1/devices", null)
        val items = json.optJSONArray("items")
            ?: throw AuthProtocolException("missing devices items")
        return buildList {
            for (index in 0 until items.length()) {
                val item = items.optJSONObject(index)
                    ?: throw AuthProtocolException("invalid device item")
                add(
                    DeviceView(
                        id = requireString(item, "id"),
                        routingId = requireString(item, "routing_id"),
                        signalDeviceId = requireInt(item, "signal_device_id"),
                        platform = requireString(item, "platform"),
                        status = requireString(item, "status"),
                        deviceName = item.optStringOrNull("device_name"),
                        createdAt = parseInstantOrNull(item.optStringOrNull("created_at")),
                        trustedAt = parseInstantOrNull(item.optStringOrNull("trusted_at")),
                        lastSeenAt = parseInstantOrNull(item.optStringOrNull("last_seen_at")),
                        current = item.optBoolean("current", false),
                    ),
                )
            }
        }
    }

    suspend fun approveDevice(id: String, stepUpToken: String) {
        authenticated(
            "POST",
            "/v1/devices/$id/approve",
            JSONObject().put("step_up_token", stepUpToken),
        )
    }

    suspend fun revokeDevice(id: String, stepUpToken: String) {
        authenticated(
            "POST",
            "/v1/devices/$id/revoke",
            JSONObject().put("step_up_token", stepUpToken),
        )
    }

    suspend fun revokeAllDevices(
        stepUpToken: String,
        keepCurrent: Boolean = true,
    ): Int {
        val json = authenticated(
            "POST",
            "/v1/devices/revoke-all",
            JSONObject()
                .put("step_up_token", stepUpToken)
                .put("keep_current", keepCurrent),
        )
        if (!keepCurrent) tokenStore.clear()
        return json.optInt("revoked")
    }

    /**
     * Public account/device/identity card. It never consumes a one-time
     * prekey and is used to authenticate the sender address in an incoming
     * opaque envelope against the trusted key directory (server trust, no
     * key transparency — C-02).
     */
    override suspend fun getDeviceIdentity(deviceUuid: String): DeviceIdentityView {
        require(UUID_PATTERN.matches(deviceUuid)) { "device UUID is required" }
        val json = authenticated("GET", "/v1/devices/$deviceUuid/identity", null)
        return DeviceIdentityView(
            accountId = requireString(json, "account_id"),
            deviceUuid = requireString(json, "device_uuid"),
            routingId = requireString(json, "routing_id"),
            signalDeviceId = requireInt(json, "signal_device_id"),
            identityKey = requireString(json, "identity_key"),
        )
    }

    suspend fun getOwnAddress(): OwnAddress {
        val json = authenticated("GET", "/v1/account/address", null)
        return OwnAddress(
            address = requireString(json, "address"),
            localpart = requireString(json, "localpart"),
            domain = requireString(json, "domain"),
        )
    }

    /** Resolves a remote device identity without consuming a one-time prekey. */
    override suspend fun getRemoteDeviceIdentity(
        address: String,
        deviceUuid: String,
    ): DeviceIdentityView {
        require(address.contains('@')) { "remote address is invalid" }
        require(UUID_PATTERN.matches(deviceUuid)) { "device UUID is required" }
        val encoded = URLEncoder.encode(address.trim(), "UTF-8")
        val json = authenticated(
            "GET",
            "/v1/federation/identity?address=$encoded&device=$deviceUuid",
            null,
        )
        return DeviceIdentityView(
            accountId = requireString(json, "account_id"),
            deviceUuid = requireString(json, "device_uuid"),
            routingId = requireString(json, "routing_id"),
            signalDeviceId = requireInt(json, "signal_device_id"),
            identityKey = requireString(json, "identity_key"),
        )
    }

    /**
     * Fetches a public prekey bundle for session establishment. The server
     * consumes one one-time prekey atomically; a null one-time prekey means
     * that the peer must replenish, not that the identity is unauthenticated.
     */
    override suspend fun getPreKeyBundle(deviceUuid: String): PreKeyBundleView {
        require(UUID_PATTERN.matches(deviceUuid)) { "device UUID is required" }
        return parsePreKeyBundle(authenticated("GET", "/v1/devices/$deviceUuid/bundle", null))
    }

    /**
     * Manual pairing: resolve a server device UUID + libsignal address from the
     * opaque routing id (QR/invite), then fetch its prekey bundle. No phone,
     * name or contact list is exchanged.
     */
    override suspend fun resolvePreKeyBundle(routingId: String): ResolvedPreKeyBundle {
        require(ROUTING_ID_PATTERN.matches(routingId)) { "routing id is invalid" }
        val json = authenticated("GET", "/v1/devices/resolve?routing_id=$routingId", null)
        val devices = json.optJSONArray("devices")?.let { array ->
            (0 until array.length()).map { index ->
                val item = array.getJSONObject(index)
                ResolvedDevice(
                    deviceUuid = requireString(item, "device_uuid"),
                    routingId = requireString(item, "routing_id"),
                    signalDeviceId = requireInt(item, "signal_device_id"),
                )
            }
        }.orEmpty()
        return ResolvedPreKeyBundle(
            accountId = requireString(json, "account_id"),
            deviceUuid = requireString(json, "device_uuid"),
            routingId = requireString(json, "routing_id"),
            bundle = parsePreKeyBundle(json),
            devices = devices,
        )
    }

    /**
     * Resolves active devices and prekey bundles for an address in another
     * organization through the home server's federation API. The one-time
     * prekey in each bundle is consumed by the server.
     */
    override suspend fun resolveRemotePreKeys(address: String): RemotePreKeySet {
        require(address.contains('@')) { "remote address is invalid" }
        val encoded = URLEncoder.encode(address.trim(), "UTF-8")
        val json = authenticated("GET", "/v1/federation/prekeys?address=$encoded", null)
        val devices = json.optJSONArray("devices")?.let { array ->
            (0 until array.length()).map { index ->
                val item = array.getJSONObject(index)
                RemotePreKeyDevice(
                    deviceUuid = requireString(item, "device_uuid"),
                    routingId = requireString(item, "routing_id"),
                    bundle = parsePreKeyBundle(item.getJSONObject("bundle")),
                )
            }
        }.orEmpty()
        return RemotePreKeySet(
            address = requireString(json, "address"),
            domain = requireString(json, "domain"),
            localpart = requireString(json, "localpart"),
            accountId = requireString(json, "account_id"),
            devices = devices,
        )
    }

    /**
     * Sends an opaque Signal ciphertext for a remote address through the home
     * server's signed federation path.
     */
    override suspend fun sendRemoteEnvelope(
        address: String,
        envelopeId: String,
        recipientRoutingId: String,
        ciphertext: ByteArray,
        ttlSeconds: Long,
    ): RemoteEnvelopeAck {
        require(address.contains('@')) { "remote address is invalid" }
        require(envelopeId.isNotBlank()) { "envelope id is required" }
        require(ttlSeconds in 60..(7 * 24 * 60 * 60)) { "ttl is invalid" }
        val body = JSONObject()
            .put("recipient_address", address.trim())
            .put("id", envelopeId)
            .put("recipient_routing_id", recipientRoutingId)
            .put(
                "ciphertext",
                Base64.getUrlEncoder().withoutPadding().encodeToString(ciphertext),
            )
            .put("ttl_seconds", ttlSeconds)
        val json = authenticated("POST", "/v1/federation/envelopes", body)
        return RemoteEnvelopeAck(
            envelopeId = requireString(json, "envelope_id"),
            createdAt = requireString(json, "created_at"),
            expiresAt = requireString(json, "expires_at"),
        )
    }

    /**
     * Replenishes public prekeys for the current device. The server accepts
     * only the owning device and never returns private material. Signed/Kyber
     * records are idempotent; one-time prekeys are consumed by peers.
     */
    override suspend fun uploadPreKeys(
        deviceUuid: String,
        signedPreKeys: List<DevicePreKey>,
        kyberPreKeys: List<DevicePreKey>,
        oneTimePreKeys: List<DevicePreKey>,
    ): Int {
        require(UUID_PATTERN.matches(deviceUuid)) { "device UUID is required" }
        val body = JSONObject()
        if (signedPreKeys.isNotEmpty()) {
            body.put("signed_prekeys", preKeyArray(signedPreKeys, signatureRequired = true))
        }
        if (kyberPreKeys.isNotEmpty()) {
            body.put("kyber_prekeys", preKeyArray(kyberPreKeys, signatureRequired = true))
        }
        if (oneTimePreKeys.isNotEmpty()) {
            body.put("one_time_prekeys", preKeyArray(oneTimePreKeys, signatureRequired = false))
        }
        val json = authenticated("POST", "/v1/devices/$deviceUuid/keys", body)
        return json.optInt("accepted")
    }

    suspend fun logout() {
        authenticated("POST", "/v1/auth/logout", null)
        tokenStore.clear()
    }

    suspend fun deleteAccount(stepUpToken: String) {
        authenticated(
            "DELETE",
            "/v1/account",
            JSONObject().put("step_up_token", stepUpToken),
        )
        tokenStore.clear()
    }

    suspend fun beginAddPasskey(stepUpToken: String): PasskeyOptions = parsePasskeyOptions(
        authenticated(
            "POST",
            "/v1/account/passkeys/begin",
            JSONObject().put("step_up_token", stepUpToken),
        ),
    )

    suspend fun completeAddPasskey(
        flowId: String,
        responseJson: String,
    ): PasskeyRegistrationComplete {
        val json = authenticated(
            "POST",
            "/v1/account/passkeys/complete",
            JSONObject()
                .put("flow_id", flowId)
                .put("response", parseJsonObject(responseJson)),
        )
        return PasskeyRegistrationComplete(
            credentialId = requireString(json, "credential_id"),
            verified = json.optBoolean("verified", false),
        )
    }

    suspend fun beginStepUp(action: String): PasskeyOptions = parsePasskeyOptions(
        authenticated(
            "POST",
            "/v1/auth/step-up/options",
            JSONObject().put("action", action),
        ),
    )

    suspend fun verifyStepUp(
        flowId: String,
        webauthnResponseJson: String,
        totpCode: String,
    ): StepUpToken {
        val json = authenticated(
            "POST",
            "/v1/auth/step-up/verify",
            JSONObject()
                .put("flow_id", flowId)
                .put("webauthn_response", parseJsonObject(webauthnResponseJson))
                .put("totp_code", totpCode),
        )
        return StepUpToken(
            stepUpToken = requireString(json, "step_up_token"),
            expiresAt = requireInstant(json, "expires_at"),
        )
    }

    suspend fun registerPushToken(
        provider: String,
        token: String,
    ): PushTokenRegistration {
        val json = authenticated(
            "POST",
            "/v1/push-tokens",
            JSONObject().put("provider", provider).put("token", token),
        )
        return PushTokenRegistration(
            id = requireString(json, "id"),
            provider = requireString(json, "provider"),
        )
    }

    suspend fun deletePushToken() {
        authenticated("DELETE", "/v1/push-tokens", null)
    }

    // ------------------------------------------------------------------
    // Recovery
    // ------------------------------------------------------------------

    suspend fun startRecovery(phone: String, codes: List<String>): RecoveryStart {
        val array = JSONArray()
        codes.forEach(array::put)
        val json = parseResponse(
            executeRaw(
                "POST",
                "/v1/auth/recovery/start",
                JSONObject().put("phone", phone).put("codes", array),
                AuthMode.NONE,
            ),
        )
        return RecoveryStart(
            requestId = requireString(json, "request_id"),
            claimSecret = requireString(json, "claim_secret"),
            notBefore = requireInstant(json, "not_before"),
            expiresAt = requireInstant(json, "expires_at"),
        )
    }

    /** Lost passkey: TOTP + one recovery code → short-lived recovery ticket. */
    suspend fun recoverPasskeyWithTotp(
        phone: String,
        totpCode: String,
        recoveryCode: String,
    ): String {
        val json = parseResponse(
            executeRaw(
                "POST",
                "/v1/auth/recovery/passkey",
                JSONObject()
                    .put("phone", phone)
                    .put("totp_code", totpCode)
                    .put("recovery_code", recoveryCode),
                AuthMode.NONE,
            ),
        )
        return requireString(json, "ticket")
    }

    /** Lost TOTP: passkey-login ticket + one recovery code → recovery ticket. */
    suspend fun recoverTotpWithPasskey(
        loginTicket: String,
        recoveryCode: String,
    ): String {
        val json = parseResponse(
            executeRaw(
                "POST",
                "/v1/auth/recovery/totp",
                JSONObject()
                    .put("ticket", loginTicket)
                    .put("recovery_code", recoveryCode),
                AuthMode.NONE,
            ),
        )
        return requireString(json, "ticket")
    }

    /**
     * Lost-TOTP recovery fallback. It requires a passkey login ticket and the
     * already-registered phone; SMS only opens a recovery ticket, never a
     * normal login.
     */
    suspend fun startRecoverySms(loginTicket: String, phone: String): SmsStart {
        val json = parseResponse(
            executeRaw(
                "POST",
                "/v1/auth/recovery/sms/start",
                JSONObject()
                    .put("ticket", loginTicket)
                    .put("phone", phone),
                AuthMode.NONE,
            ),
        )
        return SmsStart(
            challengeId = requireString(json, "challenge_id"),
            expiresIn = requireLong(json, "expires_in"),
        )
    }

    suspend fun verifyRecoverySms(
        loginTicket: String,
        phone: String,
        challengeId: String,
        code: String,
    ): String {
        val json = parseResponse(
            executeRaw(
                "POST",
                "/v1/auth/recovery/sms/verify",
                JSONObject()
                    .put("ticket", loginTicket)
                    .put("phone", phone)
                    .put("challenge_id", challengeId)
                    .put("code", code),
                AuthMode.NONE,
            ),
        )
        return requireString(json, "ticket")
    }

    /**
     * Lost passkey SMS fallback: TOTP is verified server-side before the SMS is
     * sent. The SMS result is only a recovery ticket for replacement passkey
     * enrollment, never a normal login.
     */
    suspend fun startRecoveryPasskeySms(phone: String, totpCode: String): SmsStart {
        val json = parseResponse(
            executeRaw(
                "POST",
                "/v1/auth/recovery/passkey/sms/start",
                JSONObject()
                    .put("phone", phone)
                    .put("totp_code", totpCode),
                AuthMode.NONE,
            ),
        )
        return SmsStart(
            challengeId = requireString(json, "challenge_id"),
            expiresIn = requireLong(json, "expires_in"),
        )
    }

    suspend fun verifyRecoveryPasskeySms(
        phone: String,
        challengeId: String,
        code: String,
    ): String {
        val json = parseResponse(
            executeRaw(
                "POST",
                "/v1/auth/recovery/passkey/sms/verify",
                JSONObject()
                    .put("phone", phone)
                    .put("challenge_id", challengeId)
                    .put("code", code),
                AuthMode.NONE,
            ),
        )
        return requireString(json, "ticket")
    }

    suspend fun claimRecovery(requestId: String, claimSecret: String): String {
        val json = parseResponse(
            executeRaw(
                "POST",
                "/v1/auth/recovery/claim",
                JSONObject()
                    .put("request_id", requestId)
                    .put("claim_secret", claimSecret),
                AuthMode.NONE,
            ),
        )
        return requireString(json, "ticket")
    }

    suspend fun cancelRecovery(requestId: String) {
        authenticated(
            "POST",
            "/v1/auth/recovery/cancel",
            JSONObject().put("request_id", requestId),
        )
    }

    suspend fun listRecoveryRequests(): List<RecoveryRequest> {
        val json = authenticated("GET", "/v1/auth/recovery/requests", null)
        val items = json.optJSONArray("items")
            ?: throw AuthProtocolException("missing recovery items")
        return buildList {
            for (index in 0 until items.length()) {
                val item = items.optJSONObject(index)
                    ?: throw AuthProtocolException("invalid recovery item")
                add(
                    RecoveryRequest(
                        requestId = requireString(item, "request_id"),
                        requestedAt = requireInstant(item, "requested_at"),
                        notBefore = requireInstant(item, "not_before"),
                        expiresAt = requireInstant(item, "expires_at"),
                    ),
                )
            }
        }
    }

    // ------------------------------------------------------------------
    // HTTP core
    // ------------------------------------------------------------------

    private enum class AuthMode { NONE, ACCESS, REFRESH_PROOF }

    private data class RawResponse(
        val code: Int,
        val body: String,
        val retryAfterSeconds: Long?,
        val wwwAuthenticate: String?,
    )

    private suspend fun authenticated(
        method: String,
        path: String,
        body: JSONObject?,
    ): JSONObject {
        val firstToken = accessToken()
        var raw = executeRaw(method, path, body, AuthMode.ACCESS, firstToken)
        if (raw.code == 401) {
            val refreshed = forceRefresh(firstToken)
            raw = executeRaw(method, path, body, AuthMode.ACCESS, refreshed)
            if (raw.code == 401) {
                tokenStore.clear()
                throw toException(raw)
            }
        }
        return parseResponse(raw)
    }

    private suspend fun executeRaw(
        method: String,
        path: String,
        body: JSONObject?,
        mode: AuthMode,
        accessToken: String? = null,
    ): RawResponse {
        val url = baseUrl.resolve(path)
            ?: throw AuthProtocolException("invalid auth path")
        val builder = Request.Builder()
            .url(url)
            .header("Accept", "application/json")
            .header("Cache-Control", "no-store")
        when (mode) {
            AuthMode.NONE -> Unit
            AuthMode.ACCESS -> {
                val token = accessToken
                    ?: throw AuthApiException(401, "not_authenticated")
                builder.header("Authorization", "DPoP $token")
                builder.header("DPoP", dpopProofFactory.create(method, url, token))
            }
            AuthMode.REFRESH_PROOF -> {
                // Refresh is authenticated only by the DPoP key + refresh token;
                // the server rejects any ath claim on this request.
                builder.header("DPoP", dpopProofFactory.createWithoutAccessToken(method, url))
            }
        }
        val requestBody: RequestBody? = when {
            body != null -> body.toString().toRequestBody(jsonMediaType)
            method == "GET" -> null
            method == "DELETE" -> null
            else -> ByteArray(0).toRequestBody(null)
        }
        builder.method(method, requestBody)
        val response = httpClient.newCall(builder.build()).execute()
        response.use {
            val responseBody = it.body?.string().orEmpty()
            return RawResponse(
                code = it.code,
                body = responseBody,
                retryAfterSeconds = parseRetryAfter(it.header("Retry-After")),
                wwwAuthenticate = it.header("WWW-Authenticate"),
            )
        }
    }

    private fun parseResponse(raw: RawResponse): JSONObject {
        if (raw.code !in 200..299) throw toException(raw)
        if (raw.body.isBlank()) return JSONObject()
        return try {
            JSONObject(raw.body)
        } catch (_: Exception) {
            throw AuthProtocolException("invalid auth JSON")
        }
    }

    private fun toException(raw: RawResponse): AuthApiException {
        val error = try {
            JSONObject(raw.body).optStringOrNull("error")
        } catch (_: Exception) {
            null
        }
        return AuthApiException(
            httpStatus = raw.code,
            error = error,
            retryAfterSeconds = raw.retryAfterSeconds,
            wwwAuthenticate = raw.wwwAuthenticate,
        )
    }

    private fun parseTokens(json: JSONObject): AuthTokens {
        val access = requireString(json, "access_token")
        val refresh = requireString(json, "refresh_token")
        val expiresIn = requireLong(json, "expires_in")
        val expiresAt = clock.instant().epochSecond + expiresIn
        tokenStore.save(
            StoredTokens(
                accessToken = access,
                refreshToken = refresh,
                expiresAtEpochSeconds = expiresAt,
            ),
        )
        return AuthTokens(
            accessToken = access,
            refreshToken = refresh,
            expiresIn = expiresIn,
            expiresAtEpochSeconds = expiresAt,
            tokenType = json.optString("token_type", "DPoP"),
            deviceStatus = json.optString("device_status", "active"),
        )
    }

    private fun parsePasskeyOptions(json: JSONObject): PasskeyOptions {
        val options = json.optJSONObject("options")
            ?: throw AuthProtocolException("missing WebAuthn options")
        return PasskeyOptions(
            flowId = requireString(json, "flow_id"),
            optionsJson = options.toString(),
        )
    }

    private fun parseRetryAfter(value: String?): Long? {
        if (value == null) return null
        return value.trim().toLongOrNull()?.coerceAtLeast(0)
    }

    private fun parseJsonObject(value: String): JSONObject {
        return try {
            JSONObject(value)
        } catch (_: Exception) {
            throw AuthProtocolException("invalid WebAuthn response JSON")
        }
    }

    companion object {
        private const val TOKEN_SKEW_SECONDS: Long = 30

        internal fun parseInstantOrNull(value: String?): Instant? {
            if (value.isNullOrBlank()) return null
            return try {
                Instant.parse(value)
            } catch (_: DateTimeParseException) {
                null
            }
        }
    }

    private suspend fun deviceJsonWithAttestation(
        device: DeviceRegistrationInput,
        challenge: String,
    ): JSONObject {
        val json = device.toJson()
        attestationProvider.token(challenge)
            ?.takeIf { it.isNotBlank() }
            ?.let { json.put("attestationToken", it) }
        return json
    }
}

/** Short name commonly used by callers. */
typealias AuthApi = TesseraAuthClient

private fun JSONObject.optStringOrNull(name: String): String? {
    if (!has(name) || isNull(name)) return null
    return optString(name).takeIf { it.isNotEmpty() }
}

private fun requireString(json: JSONObject, name: String): String =
    json.optStringOrNull(name) ?: throw AuthProtocolException("missing $name")

private fun requireInt(json: JSONObject, name: String): Int {
    if (!json.has(name) || json.isNull(name)) {
        throw AuthProtocolException("missing $name")
    }
    val value = json.optInt(name, Int.MIN_VALUE)
    if (value == Int.MIN_VALUE) throw AuthProtocolException("invalid $name")
    return value
}

private fun requireLong(json: JSONObject, name: String): Long {
    if (!json.has(name)) throw AuthProtocolException("missing $name")
    return json.optLong(name)
}

private fun requireInstant(json: JSONObject, name: String): Instant =
    TesseraAuthClient.parseInstantOrNull(requireString(json, name))
        ?: throw AuthProtocolException("invalid $name")

private fun parsePreKeyBundle(json: JSONObject): PreKeyBundleView {
    val signed = json.optJSONObject("signed_prekey")
        ?: throw AuthProtocolException("missing signed_prekey")
    val kyber = json.optJSONObject("kyber_prekey")
        ?: throw AuthProtocolException("missing kyber_prekey")
    return PreKeyBundleView(
        deviceId = requireInt(json, "device_id"),
        registrationId = requireInt(json, "registration_id"),
        identityKey = requireString(json, "identity_key"),
        signedPreKey = parsePublicPreKey(signed, signatureRequired = true),
        kyberPreKey = parsePublicPreKey(kyber, signatureRequired = true),
        oneTimePreKey = json.optJSONObject("one_time_prekey")
            ?.let { parsePublicPreKey(it, signatureRequired = false) },
    )
}

private fun parsePublicPreKey(json: JSONObject, signatureRequired: Boolean): PublicPreKey {
    val signature = json.optStringOrNull("signature")
    if (signatureRequired && signature == null) {
        throw AuthProtocolException("missing prekey signature")
    }
    return PublicPreKey(
        id = requireInt(json, "id"),
        publicKey = requireString(json, "public_key"),
        signature = signature,
    )
}

private fun preKeyJson(key: DevicePreKey, signatureRequired: Boolean): JSONObject {
    val json = JSONObject()
        .put("id", key.id)
        .put("publicKey", key.publicKey)
    val signature = key.signature
    if (signatureRequired && signature == null) {
        throw IllegalArgumentException("prekey signature is required")
    }
    if (signature != null) json.put("signature", signature)
    return json
}

private fun preKeyArray(keys: List<DevicePreKey>, signatureRequired: Boolean): JSONArray {
    val array = JSONArray()
    keys.forEach { array.put(preKeyJson(it, signatureRequired)) }
    return array
}

private val UUID_PATTERN = Regex(
    "^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
    RegexOption.IGNORE_CASE,
)
private val ROUTING_ID_PATTERN = Regex("^[A-Za-z0-9_-]{22}$")

/**
 * Production factory. Builds a TLS 1.3/2-pin/no-redirect/no-cache client and
 * never exposes it without pins. Localhost HTTP is only possible by constructing
 * TesseraAuthClient directly in tests.
 */
object TesseraAuthClientFactory {
    fun create(
        baseUrl: String,
        pins: List<String>,
        dpopProofFactory: DpopProofFactory,
        tokenStore: AuthTokenStore,
        clock: Clock = Clock.systemUTC(),
        attestationProvider: AttestationProvider = AttestationProvider { _ -> null },
    ): TesseraAuthClient {
        require(pins.size == 2) { "exactly two SPKI pins are required (active + backup)" }
        require(pins.all { it.startsWith("sha256/") }) {
            "pins must be OkHttp sha256/ SPKI pins"
        }
        val url = baseUrl.toHttpUrlOrNull() ?: error("invalid auth base URL")
        require(url.isHttps) { "auth base URL must use HTTPS" }
        require(url.query == null && url.fragment == null) {
            "auth base URL must not contain a query or fragment"
        }
        val tls13 = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
            .tlsVersions(TlsVersion.TLS_1_3)
            .build()
        val pinner = CertificatePinner.Builder()
            .add(url.host, *pins.toTypedArray())
            .build()
        val client = OkHttpClient.Builder()
            .connectionSpecs(listOf(tls13))
            .certificatePinner(pinner)
            .followRedirects(false)
            .followSslRedirects(false)
            .retryOnConnectionFailure(false)
            .cache(null)
            .build()
        return TesseraAuthClient(
            baseUrl = url,
            httpClient = client,
            dpopProofFactory = dpopProofFactory,
            tokenStore = tokenStore,
            clock = clock,
            attestationProvider = attestationProvider,
        )
    }
}
