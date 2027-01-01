package com.tessera.app

import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test

class ServerConfigTest {
    private val pins = listOf(
        "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "sha256/BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
    )

    @Test
    fun normalizesServerUrlPinsAndOrgName() {
        val normalized = ServerConfigValidator.normalize(
            "https://messenger.example.org/",
            pins,
            "Example Org",
        )
        assertEquals("https://messenger.example.org", normalized.baseUrl)
        assertEquals(pins, normalized.pins)
        assertEquals("Example Org", normalized.orgName)
    }

    @Test
    fun rejectsNonHttpsAndWrongPinCount() {
        try {
            ServerConfigValidator.normalize("http://messenger.example.org", pins, "")
            fail("non-HTTPS server URL was accepted")
        } catch (_: AppConfigException) {
            // expected
        }
        try {
            ServerConfigValidator.normalize(
                "https://messenger.example.org",
                listOf(pins.first()),
                "",
            )
            fail("one-pin configuration was accepted")
        } catch (_: AppConfigException) {
            // expected
        }
    }
}
