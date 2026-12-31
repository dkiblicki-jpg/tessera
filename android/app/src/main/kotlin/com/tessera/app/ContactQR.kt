package com.tessera.app

import java.net.URI

/**
 * Contact QR carries only the opaque 22-character routing id. No phone number,
 * name or key material is encoded. This matches the iOS ContactQR payload.
 */
object ContactQR {
    private const val SCHEME = "tessera"
    private const val HOST = "contact"

    fun payload(routingId: String): String = "$SCHEME://$HOST/$routingId"

    fun parse(raw: String): String? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null
        val uri = runCatching { URI(trimmed) }.getOrNull()
        if (uri != null &&
            uri.scheme?.lowercase() == SCHEME &&
            uri.host?.lowercase() == HOST
        ) {
            val id = uri.path.orEmpty().trim('/')
            return id.takeIf { it.isNotEmpty() }
        }
        return trimmed
    }
}
