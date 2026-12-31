package com.tessera.core.auth

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.JWSSigner
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import com.nimbusds.jose.util.Base64URL
import okhttp3.HttpUrl
import java.security.MessageDigest
import java.time.Clock
import java.util.Locale
import java.util.UUID

/**
 * A P-256 signing key. The production implementation is Android Keystore;
 * the private key never leaves the Keystore. The returned [JWSSigner] uses
 * Nimbus's fresh Signature instance against that non-exportable key.
 */
interface DpopSigningKey {
    val publicJwk: ECKey
    fun jwsSigner(): JWSSigner
}

/**
 * Builds a fresh DPoP proof (RFC 9449) for one HTTP request. Only the proof
 * envelope is constructed here; ES256 signing is delegated to [DpopSigningKey]
 * and the JOSE serialization is performed by Nimbus.
 */
class DpopProofFactory(
    private val key: DpopSigningKey,
    private val clock: Clock = Clock.systemUTC(),
    private val jtiFactory: () -> String = { UUID.randomUUID().toString() },
) {
    fun create(
        method: String,
        url: HttpUrl,
        accessToken: String,
        nonce: String? = null,
    ): String {
        require(accessToken.isNotEmpty()) { "access token is required" }
        return build(method, url, accessToken, nonce)
    }

    /**
     * Refresh-token proof for `/v1/auth/token/refresh`: the server requires a
     * DPoP proof bound to the DPoP key but deliberately WITHOUT an `ath` claim
     * (there is no access token in that request).
     */
    fun createWithoutAccessToken(
        method: String,
        url: HttpUrl,
        nonce: String? = null,
    ): String = build(method, url, accessToken = null, nonce = nonce)

    private fun build(
        method: String,
        url: HttpUrl,
        accessToken: String?,
        nonce: String?,
    ): String {
        require(method.isNotBlank()) { "method is required" }

        val claims = JWTClaimsSet.Builder()
            .claim("htm", method.uppercase(Locale.US))
            .claim("htu", htu(url))
            .claim("iat", clock.instant().epochSecond)
            .jwtID(jtiFactory())
            .apply {
                if (accessToken != null) claim("ath", accessTokenHash(accessToken))
                if (nonce != null) claim("nonce", nonce)
            }
            .build()

        val header = JWSHeader.Builder(JWSAlgorithm.ES256)
            .type(JOSEObjectType("dpop+jwt"))
            .jwk(key.publicJwk)
            .build()

        val jwt = SignedJWT(header, claims)
        jwt.sign(key.jwsSigner())
        return jwt.serialize()
    }

    companion object {
        /** RFC 9449: htu carries no query or fragment. */
        fun htu(url: HttpUrl): String =
            url.newBuilder().query(null).fragment(null).build().toString()

        fun accessTokenHash(accessToken: String): String {
            val digest = MessageDigest.getInstance("SHA-256")
                .digest(accessToken.toByteArray(Charsets.US_ASCII))
            return Base64URL.encode(digest).toString()
        }
    }
}

