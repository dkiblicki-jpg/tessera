package com.tessera.core.auth

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant
import java.security.SecureRandom

class TotpGeneratorTest {
    // RFC 6238 Appendix B, SHA-1, secret = ASCII "12345678901234567890".
    private val secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

    @Test
    fun matchesRfc6238Sha1SixDigitVectors() {
        assertEquals("287082", TotpGenerator.code(secret, Instant.ofEpochSecond(59)))
        assertEquals("081804", TotpGenerator.code(secret, Instant.ofEpochSecond(1_111_111_109)))
        assertEquals("050471", TotpGenerator.code(secret, Instant.ofEpochSecond(1_111_111_111)))
        assertEquals("005924", TotpGenerator.code(secret, Instant.ofEpochSecond(1_234_567_890)))
        assertEquals("279037", TotpGenerator.code(secret, Instant.ofEpochSecond(2_000_000_000)))
        assertEquals("353130", TotpGenerator.code(secret, Instant.ofEpochSecond(20_000_000_000)))
    }

    @Test
    fun generatedSecretIs160BitBase32AcceptedByServerRules() {
        val generated = TotpGenerator.generateSecret(SecureRandom())
        assertEquals(32, generated.length)
        assertEquals(20, Base32.decode(generated).size)
        assertTrue(generated.matches(Regex("^[A-Z2-7]+$")))
        assertEquals(1L, TotpGenerator.remainingSeconds(Instant.ofEpochSecond(59)))
    }
}
