package com.tessera.core.auth

import java.time.Instant

/**
 * HTTP failure from the auth API. The message never contains request bodies,
 * tokens, TOTP codes, recovery codes, WebAuthn payloads or envelope data.
 */
class AuthApiException(
    val httpStatus: Int,
    val error: String?,
    val retryAfterSeconds: Long? = null,
    val wwwAuthenticate: String? = null,
) : Exception(
    "auth HTTP $httpStatus" + if (error == null) "" else " ($error)",
) {
    val code: Int get() = httpStatus
}

/** Malformed or unexpectedly shaped auth response. */
class AuthProtocolException(message: String) : Exception(message)

data class SmsStart(
    val challengeId: String,
    val expiresIn: Long,
)

data class SmsVerify(
    val mode: String,
    val ticket: String?,
)

data class PasskeyOptions(
    val flowId: String,
    val optionsJson: String,
)

data class PasskeyRegistrationComplete(
    val credentialId: String,
    val verified: Boolean,
)

data class PasskeyLoginResult(
    val ticket: String,
    val suggestedSignalDeviceId: Int,
)

data class TotpEnrollment(
    val confirmed: Boolean,
)

data class AuthTokens(
    val accessToken: String,
    val refreshToken: String,
    val expiresIn: Long,
    val expiresAtEpochSeconds: Long,
    val tokenType: String,
    val deviceStatus: String,
) {
    override fun toString(): String =
        "AuthTokens(accessToken=<redacted>, refreshToken=<redacted>, " +
            "expiresIn=$expiresIn, expiresAtEpochSeconds=$expiresAtEpochSeconds, " +
            "tokenType=$tokenType, deviceStatus=$deviceStatus)"
}

data class DeviceView(
    val id: String,
    val routingId: String,
    val signalDeviceId: Int,
    val platform: String,
    val status: String,
    val deviceName: String?,
    val createdAt: Instant?,
    val trustedAt: Instant?,
    val lastSeenAt: Instant?,
    val current: Boolean,
)

data class PasskeyView(
    val id: String,
    val createdAt: Instant?,
    val lastUsedAt: Instant?,
    val backedUp: Boolean?,
    val deviceType: String?,
    val transports: List<String>,
    val label: String? = null,
)

data class OwnDevice(
    val deviceUuid: String,
    val routingId: String,
    val signalDeviceId: Int,
)

data class RecoveryStart(
    val requestId: String,
    val claimSecret: String,
    val notBefore: Instant,
    val expiresAt: Instant,
)

data class RecoveryRequest(
    val requestId: String,
    val requestedAt: Instant,
    val notBefore: Instant,
    val expiresAt: Instant,
)

data class PublicPreKey(
    val id: Int,
    val publicKey: String,
    val signature: String? = null,
)

/** Server response for GET /v1/devices/{uuid}/bundle and resolve. */
data class PreKeyBundleView(
    val deviceId: Int,
    val registrationId: Int,
    val identityKey: String,
    val signedPreKey: PublicPreKey,
    val kyberPreKey: PublicPreKey,
    val oneTimePreKey: PublicPreKey?,
)

/**
 * Manual pairing result. The account id and signal device id are the two
 * components of the libsignal address; the routing id remains the opaque
 * relay address.
 */
data class ResolvedDevice(
    val deviceUuid: String,
    val routingId: String,
    val signalDeviceId: Int,
)

data class ResolvedPreKeyBundle(
    val accountId: String,
    val deviceUuid: String,
    val routingId: String,
    val bundle: PreKeyBundleView,
    val devices: List<ResolvedDevice> = emptyList(),
)

/**
 * Server-authenticated account/device/identity binding. Used to authenticate
 * the sender address in an opaque client envelope without consuming an OTK.
 */
data class DeviceIdentityView(
    val accountId: String,
    val deviceUuid: String,
    val routingId: String,
    val signalDeviceId: Int,
    val identityKey: String,
)

/**
 * Minimal prekey/device-directory port. The production implementation is
 * [TesseraAuthClient]; ChatTransport tests replace only this seam.
 */
interface PreKeyDirectory {
    suspend fun getDeviceIdentity(deviceUuid: String): DeviceIdentityView
    suspend fun getPreKeyBundle(deviceUuid: String): PreKeyBundleView
    suspend fun resolvePreKeyBundle(routingId: String): ResolvedPreKeyBundle
    suspend fun uploadPreKeys(
        deviceUuid: String,
        signedPreKeys: List<DevicePreKey> = emptyList(),
        kyberPreKeys: List<DevicePreKey> = emptyList(),
        oneTimePreKeys: List<DevicePreKey> = emptyList(),
    ): Int
}

/** Device-facing federation operations through the home server. */
interface RemoteFederationTransport {
    suspend fun resolveRemotePreKeys(address: String): RemotePreKeySet
    suspend fun sendRemoteEnvelope(
        address: String,
        envelopeId: String,
        recipientRoutingId: String,
        ciphertext: ByteArray,
        ttlSeconds: Long = 7 * 24 * 60 * 60,
    ): RemoteEnvelopeAck
    suspend fun getRemoteDeviceIdentity(
        address: String,
        deviceUuid: String,
    ): DeviceIdentityView
}

data class PushTokenRegistration(
    val id: String,
    val provider: String,
)

data class StepUpToken(
    val stepUpToken: String,
    val expiresAt: Instant,
)
