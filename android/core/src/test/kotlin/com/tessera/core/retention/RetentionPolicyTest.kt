package com.tessera.core.retention

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RetentionPolicyTest {
    private val sevenDaysMillis = 7L * 24L * 60L * 60L * 1000L

    @Test
    fun ttlIsExactlySevenDays() {
        assertEquals(sevenDaysMillis, RetentionPolicy.TTL_MILLIS)
        assertEquals(7L, RetentionPolicy.ttlDays())
        assertEquals(1_000L + sevenDaysMillis, RetentionPolicy.expiresAt(1_000L))
    }

    @Test
    fun expiryIsAtTheInclusiveBoundary() {
        val expiresAt = RetentionPolicy.expiresAt(10_000L)
        assertFalse(RetentionPolicy.isExpired(expiresAt, expiresAt - 1))
        assertTrue(RetentionPolicy.isExpired(expiresAt, expiresAt))
        assertTrue(RetentionPolicy.isExpired(expiresAt, expiresAt + 1))
    }

    @Test
    fun clockIsDeterministicAndPurgeBoundaryDoesNotDependOnWallClock() {
        val created = 1_700_000_000_000L
        val expiry = RetentionPolicy.expiresAt(created)
        val records = listOf(
            "alive" to expiry + 1,
            "boundary" to expiry,
            "old" to expiry - sevenDaysMillis,
        )
        val expired = records.filter { (_, expiresAt) ->
            RetentionPolicy.isExpired(expiresAt, expiry)
        }.map { it.first }
        assertEquals(listOf("boundary", "old"), expired)
    }
}
