package com.tessera.app

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.tessera.core.auth.AttestationProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.spec.ECGenParameterSpec
import java.util.Base64

/**
 * Generates a fresh Android Keystore P-256 key with an attestation challenge
 * for each registration/login ticket. The token carries the DER certificate
 * chain; the server validates the chain, challenge, app package and signing
 * certificate. No private key material leaves the Keystore.
 */
class AndroidKeyAttestationProvider : AttestationProvider {
    override suspend fun token(challenge: String): String? = withContext(Dispatchers.IO) {
        require(challenge.isNotEmpty()) { "attestation challenge is required" }
        val alias = "tessera-key-attestation"
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
        val generator = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_EC,
            "AndroidKeyStore",
        )
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge(challenge.toByteArray(Charsets.UTF_8))
            .build()
        generator.initialize(spec)
        generator.generateKeyPair()
        val chain = keyStore.getCertificateChain(alias)
            ?: return@withContext null
        if (chain.isEmpty()) return@withContext null
        val certificates = JSONArray()
        for (certificate in chain) {
            certificates.put(
                Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(certificate.encoded),
            )
        }
        JSONObject().put("certificate_chain", certificates).toString()
    }
}
