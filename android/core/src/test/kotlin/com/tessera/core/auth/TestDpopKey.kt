package com.tessera.core.auth

import com.nimbusds.jose.JWSSigner
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import java.security.KeyPairGenerator
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

/** Test-only software P-256 key. Production uses Android Keystore. */
class TestDpopKey : DpopSigningKey {
    private val pair = KeyPairGenerator.getInstance("EC").run {
        initialize(ECGenParameterSpec("secp256r1"))
        generateKeyPair()
    }

    override val publicJwk: ECKey =
        ECKey.Builder(Curve.P_256, pair.public as ECPublicKey).build()

    override fun jwsSigner(): JWSSigner = ECDSASigner(pair.private as ECPrivateKey)
}
