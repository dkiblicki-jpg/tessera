package com.tessera.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ContactQRTest {
    @Test
    fun payloadRoundTrips() {
        val routingId = "AAAAAAAAAAAAAAAAAAAAAA"
        assertEquals(routingId, ContactQR.parse(ContactQR.payload(routingId)))
        assertEquals(routingId, ContactQR.parse(ContactQR.payload(routingId).uppercase()))
    }

    @Test
    fun manualRoutingIdAndEmptyInput() {
        assertEquals("BBBBBBBBBBBBBBBBBBBBBB", ContactQR.parse("  BBBBBBBBBBBBBBBBBBBBBB  "))
        assertNull(ContactQR.parse("   "))
        assertNull(ContactQR.parse("tessera://contact/"))
    }
}
