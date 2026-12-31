package com.tessera.core.auth

import com.nimbusds.jose.crypto.ECDSAVerifier
import com.nimbusds.jwt.SignedJWT
import okhttp3.HttpUrl.Companion.toHttpUrl
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64

class DpopProofTest {
    private val fixedClock = Clock.fixed(Instant.ofEpochSecond(1_900_000_000), ZoneOffset.UTC)
    private val key = TestDpopKey()
    private val factory = DpopProofFactory(
        key = key,
        clock = fixedClock,
        jtiFactory = { "fixed-jti-0001" },
    )
    private val url = "https://relay.example/v1/relay/envelopes?limit=50".toHttpUrl()
    private val accessToken = "aaaa.bbbb.cccc"

    @Test
    fun proofHasRequiredShapeAndValidEs256Signature() {
        val proof = factory.create("POST", url, accessToken)
        val jwt = SignedJWT.parse(proof)

        assertEquals("dpop+jwt", jwt.header.type.type)
        assertEquals("ES256", jwt.header.algorithm.name)
        assertNotNull(jwt.header.jwk)
        assertFalse(jwt.header.jwk.isPrivate)
        assertTrue(jwt.verify(ECDSAVerifier(key.publicJwk)))

        assertEquals("POST", jwt.jwtClaimsSet.getStringClaim("htm"))
        assertEquals("https://relay.example/v1/relay/envelopes", jwt.jwtClaimsSet.getStringClaim("htu"))
        assertEquals(
            1_900_000_000L,
            (jwt.payload.toJSONObject()["iat"] as Number).toLong(),
        )
        assertEquals("fixed-jti-0001", jwt.jwtClaimsSet.getJWTID())
        assertEquals(
            DpopProofFactory.accessTokenHash(accessToken),
            jwt.jwtClaimsSet.getStringClaim("ath"),
        )
    }

    @Test
    fun athIsSha256OfAccessToken() {
        val expected = java.security.MessageDigest.getInstance("SHA-256")
            .digest(accessToken.toByteArray(Charsets.US_ASCII))
            .let { Base64.getUrlEncoder().withoutPadding().encodeToString(it) }
        assertEquals(expected, DpopProofFactory.accessTokenHash(accessToken))
    }

    @Test
    fun htuStripsQueryAndFragment() {
        val withFragment = "https://relay.example/v1/x?y=1#z".toHttpUrl()
        assertEquals("https://relay.example/v1/x", DpopProofFactory.htu(withFragment))
    }

    @Test
    fun changingTheMethodChangesTheSignedClaims() {
        val one = SignedJWT.parse(factory.create("GET", url, accessToken))
        val two = SignedJWT.parse(factory.create("POST", url, accessToken))
        assertNotEquals(
            one.jwtClaimsSet.getStringClaim("htm"),
            two.jwtClaimsSet.getStringClaim("htm"),
        )
        assertNotEquals(one.signature.toString(), two.signature.toString())
    }

    @Test
    fun defaultFactoryUsesUniqueJti() {
        val defaultFactory = DpopProofFactory(key, fixedClock)
        val one = SignedJWT.parse(defaultFactory.create("GET", url, accessToken))
        val two = SignedJWT.parse(defaultFactory.create("GET", url, accessToken))
        assertNotEquals(one.jwtClaimsSet.getJWTID(), two.jwtClaimsSet.getJWTID())
    }

    @Test
    fun tamperingWithSignatureBreaksVerification() {
        val proof = factory.create("GET", url, accessToken)
        val parts = proof.split(".")
        // Flip a real signature byte, not only unused base64url padding bits.
        val signatureBytes = Base64.getUrlDecoder().decode(parts[2])
        signatureBytes[0] = (signatureBytes[0].toInt() xor 0x01).toByte()
        val signature = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(signatureBytes)
        val tampered = "${parts[0]}.${parts[1]}.$signature"
        val jwt = SignedJWT.parse(tampered)
        assertFalse(jwt.verify(ECDSAVerifier(key.publicJwk)))
    }

    @Test
    fun emptyAccessTokenIsRejected() {
        try {
            factory.create("GET", url, "")
            throw AssertionError("empty token should fail")
        } catch (_: IllegalArgumentException) {
            // expected
        }
    }
}
