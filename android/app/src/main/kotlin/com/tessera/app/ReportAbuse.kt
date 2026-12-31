package com.tessera.app

import java.net.URLEncoder

/**
 * Builds a user-initiated abuse report e-mail. Message content is never
 * included automatically; the user decides what to write in their mail client.
 */
object ReportAbuse {
    const val SUBJECT = "Tessera abuse report"

    fun body(routingId: String, appVersion: String, platform: String): String =
        buildString {
            append("Reported routing id: ")
            append(routingId)
            append('\n')
            append("App: Tessera ")
            append(appVersion)
            append(" (")
            append(platform)
            append(")\n\n")
            append("Describe the issue. Message content is not attached automatically; ")
            append("include only what you choose to share.")
        }

    fun mailto(
        supportEmail: String,
        routingId: String,
        appVersion: String,
        platform: String,
    ): String {
        val subject = encode(SUBJECT)
        val body = encode(body(routingId, appVersion, platform))
        return "mailto:$supportEmail?subject=$subject&body=$body"
    }

    private fun encode(value: String): String =
        URLEncoder.encode(value, "UTF-8").replace("+", "%20")
}
