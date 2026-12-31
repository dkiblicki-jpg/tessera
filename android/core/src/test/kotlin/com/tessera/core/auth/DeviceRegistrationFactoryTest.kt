package com.tessera.core.auth

import com.tessera.core.signal.InMemorySignalStoreBackend
import com.tessera.core.signal.SignalSessionManager
import com.tessera.core.signal.TesseraSignalProtocolStore
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.signal.libsignal.protocol.SignalProtocolAddress
import java.util.Base64

class DeviceRegistrationFactoryTest {
    @Test
    fun buildsOnlyPublicDeviceRegistrationShapeFromRealLibsignalBundle() {
        val store = TesseraSignalProtocolStore(InMemorySignalStoreBackend())
        val sessions = SignalSessionManager(
            store = store,
            localAddress = SignalProtocolAddress("account", 1),
        )
        val dpop = TestDpopKey()
        val input = DeviceRegistrationFactory(
            sessions = sessions,
            dpopKey = dpop,
            deviceName = "Pixel test",
        ).create()
        val json = input.toJson()

        assertEquals("Pixel test", json.getString("name"))
        assertEquals("android", json.getString("platform"))
        assertTrue(json.getString("identityKey").isNotEmpty())
        assertTrue(json.getInt("registrationId") in 1..16383)
        assertEquals(1, json.getJSONArray("oneTimePreKeys").length())

        val signed = json.getJSONObject("signedPreKey")
        assertTrue(signed.getString("publicKey").isNotEmpty())
        assertTrue(signed.getString("signature").isNotEmpty())
        val kyber = json.getJSONObject("kyberPreKey")
        assertTrue(kyber.getString("publicKey").isNotEmpty())
        assertTrue(kyber.getString("signature").isNotEmpty())
        val otk = json.getJSONArray("oneTimePreKeys").getJSONObject(0)
        assertTrue(otk.getString("publicKey").isNotEmpty())
        assertFalse(otk.has("signature"))

        val jwk = json.getJSONObject("dpopJwk")
        assertEquals("EC", jwk.getString("kty"))
        assertEquals("P-256", jwk.getString("crv"))
        assertFalse(jwk.has("d"))
        val expectedJwk = JSONObject(dpop.publicJwk.toJSONString())
        assertEquals(expectedJwk.getString("x"), jwk.getString("x"))
        assertEquals(expectedJwk.getString("y"), jwk.getString("y"))

        val decoder = Base64.getUrlDecoder()
        assertEquals(33, decoder.decode(signed.getString("publicKey")).size)
        assertTrue(decoder.decode(json.getString("identityKey")).isNotEmpty())
        assertTrue(decoder.decode(signed.getString("signature")).isNotEmpty())
    }
}
