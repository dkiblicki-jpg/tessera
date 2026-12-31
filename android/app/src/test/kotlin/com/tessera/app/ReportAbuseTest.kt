package com.tessera.app

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ReportAbuseTest {
    @Test
    fun buildsAPrefilledMailtoWithoutMessageContent() {
        val link = ReportAbuse.mailto(
            supportEmail = "support@example.test",
            routingId = "AAAAAAAAAAAAAAAAAAAAAA",
            appVersion = "0.1.0",
            platform = "android",
        )
        assertTrue(link.startsWith("mailto:support@example.test?subject="))
        assertTrue(link.contains("Tessera%20abuse%20report"))
        assertTrue(link.contains("AAAAAAAAAAAAAAAAAAAAAA"))
        assertTrue(link.contains("0.1.0"))
        assertTrue(link.contains("android"))
        assertFalse(link.contains("message body"))
        assertFalse(link.contains("plaintext"))
    }
}
