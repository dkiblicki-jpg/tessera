package com.tessera.app

import org.junit.Assert.assertEquals
import org.junit.Test

class PlayIntegrityNonceTest {
    @Test
    fun nonceIsBase64UrlSha256OfTheTicket() {
        assertEquals(
            "c3zmD8z52oifRgXAogR5tQLrjtl-e_O12xKVzNNQsbs",
            playIntegrityNonce("ticket-1"),
        )
    }
}
