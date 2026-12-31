package com.tessera.core.auth

import com.tessera.core.signal.SignalSessionManager
import org.json.JSONArray
import org.json.JSONObject
import java.util.Base64

data class DevicePreKey(
    val id: Int,
    val publicKey: String,
    val signature: String? = null,
)

/**
 * Public device registration payload. It contains only public libsignal
 * identity/prekey material and the public DPoP JWK; no private key is present.
 */
data class DeviceRegistrationInput(
    val name: String,
    val platform: String,
    val dpopJwk: JSONObject,
    val identityKey: String,
    val registrationId: Int,
    val signedPreKey: DevicePreKey,
    val kyberPreKey: DevicePreKey,
    val oneTimePreKeys: List<DevicePreKey>,
) {
    fun toJson(): JSONObject {
        val signed = JSONObject()
            .put("id", signedPreKey.id)
            .put("publicKey", signedPreKey.publicKey)
            .put("signature", signedPreKey.signature)
        val kyber = JSONObject()
            .put("id", kyberPreKey.id)
            .put("publicKey", kyberPreKey.publicKey)
            .put("signature", kyberPreKey.signature)
        val oneTime = JSONArray()
        oneTimePreKeys.forEach { key ->
            // The server DeviceSchema accepts only id/publicKey for one-time
            // prekeys. Their authenticity is covered by the signed/identity
            // key material, not a per-OTK signature.
            oneTime.put(
                JSONObject()
                    .put("id", key.id)
                    .put("publicKey", key.publicKey),
            )
        }
        return JSONObject()
            .put("name", name)
            .put("platform", platform)
            .put("dpopJwk", dpopJwk)
            .put("identityKey", identityKey)
            .put("registrationId", registrationId)
            .put("signedPreKey", signed)
            .put("kyberPreKey", kyber)
            .put("oneTimePreKeys", oneTime)
    }
}

/**
 * Creates the public device registration object from the real libsignal store.
 * The caller owns the local private material inside SQLCipher.
 */
class DeviceRegistrationFactory(
    private val sessions: SignalSessionManager,
    private val dpopKey: DpopSigningKey,
    private val deviceName: String,
    private val platform: String = "android",
) {
    init {
        require(deviceName.isNotBlank() && deviceName.length <= 64) {
            "device name must be 1..64 characters"
        }
        require(platform == "android" || platform == "ios") {
            "platform must be android or ios"
        }
    }

    @Synchronized
    fun create(): DeviceRegistrationInput {
        val bundle = sessions.createPreKeyBundle()
        val oneTimeKey = bundle.preKey
            ?: throw IllegalStateException("libsignal returned no one-time prekey")
        val encoder = Base64.getUrlEncoder().withoutPadding()
        return DeviceRegistrationInput(
            name = deviceName,
            platform = platform,
            dpopJwk = JSONObject(dpopKey.publicJwk.toJSONString()),
            identityKey = encoder.encodeToString(bundle.identityKey.serialize()),
            registrationId = bundle.registrationId,
            signedPreKey = DevicePreKey(
                id = bundle.signedPreKeyId,
                publicKey = encoder.encodeToString(bundle.signedPreKey.serialize()),
                signature = encoder.encodeToString(bundle.signedPreKeySignature),
            ),
            kyberPreKey = DevicePreKey(
                id = bundle.kyberPreKeyId,
                publicKey = encoder.encodeToString(bundle.kyberPreKey.serialize()),
                signature = encoder.encodeToString(bundle.kyberPreKeySignature),
            ),
            oneTimePreKeys = listOf(
                DevicePreKey(
                    id = bundle.preKeyId,
                    publicKey = encoder.encodeToString(oneTimeKey.serialize()),
                ),
            ),
        )
    }
}
