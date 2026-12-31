package com.tessera.app

import java.nio.ByteBuffer
import java.util.Base64
import java.util.UUID
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class WebAuthnJsonTest {
    private val accountId = "6f0a3f1e-7f8c-4b2a-9e3d-2a5b7c8d9e0f"

    private fun uuidBytes(id: String): String {
        val uuid = UUID.fromString(id)
        val buffer = ByteBuffer.allocate(16)
            .putLong(uuid.mostSignificantBits)
            .putLong(uuid.leastSignificantBits)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(buffer.array())
    }

    @Test
    fun derivesAccountIdFromRegistrationOptions() {
        val encoded = uuidBytes(accountId)
        val json = """{"user":{"id":"$encoded"}}"""
        assertEquals(accountId, WebAuthnJson.accountIdFromRegistrationOptions(json))
    }

    @Test
    fun derivesAccountIdFromAssertionUserHandle() {
        val encoded = uuidBytes(accountId)
        val json = """{"response":{"userHandle":"$encoded"}}"""
        assertEquals(accountId, WebAuthnJson.accountIdFromAssertion(json))
    }

    @Test
    fun rejectsInvalidOrMissingUserHandles() {
        assertThrows(PasskeyException::class.java) {
            WebAuthnJson.accountIdFromRegistrationOptions("""{"user":{"id":""}}""")
        }
        assertThrows(PasskeyException::class.java) {
            WebAuthnJson.accountIdFromAssertion("""{"response":{}}""")
        }
    }
}
