package com.tessera.core.storage

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.nimbusds.jose.crypto.ECDSAVerifier
import com.nimbusds.jwt.SignedJWT
import com.tessera.core.auth.AndroidKeystoreDpopKey
import com.tessera.core.auth.DpopProofFactory
import okhttp3.HttpUrl.Companion.toHttpUrl
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.time.Clock

@RunWith(AndroidJUnit4::class)
class KeystoreInstrumentedTest {
    private val context: Context
        get() = ApplicationProvider.getApplicationContext()

    @After
    fun cleanKeys() {
        HardwareKeyVault(context).wipe()
    }

    @Test
    fun hardwareKeyVaultWrapsDekOrFailsClosedWithoutHardware() {
        val vault = HardwareKeyVault(context)
        vault.wipe()
        val first = try {
            vault.getOrCreateDek()
        } catch (_: HardwareKeyUnavailableException) {
            // Correct production behaviour on an emulator/device without a
            // hardware-backed Keystore: no software fallback.
            return
        }
        assertEquals(32, first.size)
        assertArrayEquals(first, HardwareKeyVault(context).getOrCreateDek())
        vault.wipe()
        val second = try {
            HardwareKeyVault(context).getOrCreateDek()
        } catch (_: HardwareKeyUnavailableException) {
            return
        }
        assertFalse(first.contentEquals(second))
    }

    @Test
    fun dpopKeyIsNonExportableAndProducesVerifiableProof() {
        val key = try {
            AndroidKeystoreDpopKey.getOrCreate(context)
        } catch (_: HardwareKeyUnavailableException) {
            return
        }
        assertFalse(key.publicJwk.isPrivate)
        assertEquals("P-256", key.publicJwk.curve.name)
        val factory = DpopProofFactory(key, Clock.systemUTC())
        val proof = factory.create(
            "POST",
            "https://relay.example/v1/relay/envelopes".toHttpUrl(),
            "access-token",
        )
        val jwt = SignedJWT.parse(proof)
        assertEquals("dpop+jwt", jwt.header.type.type)
        assertTrue(jwt.verify(ECDSAVerifier(key.publicJwk)))
    }
}
