package com.tessera.app

import android.content.Context
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.IntegrityTokenRequest
import com.tessera.core.auth.AttestationProvider
import kotlinx.coroutines.tasks.await

/**
 * Requests a Google Play Integrity standard token for the app/device. A zero
 * project number is allowed only in local/dev builds; a server that enables
 * attestation will reject such a request, and production builds must set
 * PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER.
 */
class PlayIntegrityAttestation(
    context: Context,
    private val cloudProjectNumber: Long,
) : AttestationProvider {
    private val appContext = context.applicationContext

    override suspend fun token(challenge: String): String? {
        if (cloudProjectNumber <= 0L) return null
        val manager = IntegrityManagerFactory.create(appContext)
        val request = IntegrityTokenRequest.builder()
            .setCloudProjectNumber(cloudProjectNumber)
            .setNonce(playIntegrityNonce(challenge))
            .build()
        return manager.requestIntegrityToken(request).await().token()
    }
}

/** Play Integrity nonce: base64url(SHA-256(challenge)) without padding. */
fun playIntegrityNonce(challenge: String): String {
    val digest = java.security.MessageDigest.getInstance("SHA-256")
        .digest(challenge.toByteArray(Charsets.UTF_8))
    return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(digest)
}
