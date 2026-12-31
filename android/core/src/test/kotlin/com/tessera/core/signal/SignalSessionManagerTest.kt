package com.tessera.core.signal

import com.tessera.core.auth.PreKeyBundleView
import com.tessera.core.auth.PublicPreKey
import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.signal.libsignal.protocol.SignalProtocolAddress
import org.signal.libsignal.protocol.message.CiphertextMessage

class SignalSessionManagerTest {
    private val aliceAddress = SignalProtocolAddress("alice", 1)
    private val bobAddress = SignalProtocolAddress("bob", 1)

    private fun manager(
        address: SignalProtocolAddress,
        backend: InMemorySignalStoreBackend = InMemorySignalStoreBackend(),
    ): SignalSessionManager {
        val store = TesseraSignalProtocolStore(backend)
        return SignalSessionManager(store, address)
    }

    @Test
    fun preKeyHandshakeAndBidirectionalRatchetRoundTrip() {
        val alice = manager(aliceAddress)
        val bob = manager(bobAddress)
        val bobBundle = bob.createPreKeyBundle()

        val changed = alice.processPreKeyBundle(bobAddress, bobBundle)
        assertFalse(changed)
        assertFalse(alice.store.isKeyChangePending(bobAddress))

        val plaintext = "hello from alice".toByteArray()
        val first = alice.encrypt(bobAddress, plaintext)
        assertEquals(CiphertextMessage.PREKEY_TYPE, first.type)
        assertTrue(bob.decrypt(aliceAddress, first).contentEquals(plaintext))

        val reply = bob.encrypt(aliceAddress, "hello from bob".toByteArray())
        assertEquals(CiphertextMessage.WHISPER_TYPE, reply.type)
        assertEquals(
            "hello from bob",
            String(alice.decrypt(bobAddress, reply)),
        )
    }

    @Test
    fun serverPreKeyBundleConvertsAndEstablishesSession() {
        val alice = manager(aliceAddress)
        val bob = manager(bobAddress)
        val bobBundle = bob.createPreKeyBundle()
        val encoder = Base64.getUrlEncoder().withoutPadding()
        val oneTime = requireNotNull(bobBundle.preKey)
        val serverBundle = PreKeyBundleView(
            deviceId = bobBundle.deviceId,
            registrationId = bobBundle.registrationId,
            identityKey = encoder.encodeToString(bobBundle.identityKey.serialize()),
            signedPreKey = PublicPreKey(
                bobBundle.signedPreKeyId,
                encoder.encodeToString(bobBundle.signedPreKey.serialize()),
                encoder.encodeToString(bobBundle.signedPreKeySignature),
            ),
            kyberPreKey = PublicPreKey(
                bobBundle.kyberPreKeyId,
                encoder.encodeToString(bobBundle.kyberPreKey.serialize()),
                encoder.encodeToString(bobBundle.kyberPreKeySignature),
            ),
            oneTimePreKey = PublicPreKey(
                bobBundle.preKeyId,
                encoder.encodeToString(oneTime.serialize()),
            ),
        )

        val changed = alice.processServerPreKeyBundle(bobAddress, serverBundle)

        assertFalse(changed)
        val message = alice.encrypt(bobAddress, "server bundle".toByteArray())
        assertEquals(
            "server bundle",
            String(bob.decrypt(aliceAddress, message)),
        )
    }

    @Test
    fun serverPreKeyBundleWithoutOneTimePreKeyStillEstablishesSession() {
        val alice = manager(aliceAddress)
        val bob = manager(bobAddress)
        val bobBundle = bob.createPreKeyBundle()
        val encoder = Base64.getUrlEncoder().withoutPadding()
        val serverBundle = PreKeyBundleView(
            deviceId = bobBundle.deviceId,
            registrationId = bobBundle.registrationId,
            identityKey = encoder.encodeToString(bobBundle.identityKey.serialize()),
            signedPreKey = PublicPreKey(
                bobBundle.signedPreKeyId,
                encoder.encodeToString(bobBundle.signedPreKey.serialize()),
                encoder.encodeToString(bobBundle.signedPreKeySignature),
            ),
            kyberPreKey = PublicPreKey(
                bobBundle.kyberPreKeyId,
                encoder.encodeToString(bobBundle.kyberPreKey.serialize()),
                encoder.encodeToString(bobBundle.kyberPreKeySignature),
            ),
            oneTimePreKey = null,
        )

        val changed = alice.processServerPreKeyBundle(bobAddress, serverBundle)

        assertFalse(changed)
        val message = alice.encrypt(bobAddress, "no otk".toByteArray())
        assertEquals("no otk", String(bob.decrypt(aliceAddress, message)))
    }

    @Test
    fun preKeyUploadGeneratesStoredOneTimePrekeysAndSignatures() {
        val manager = manager(aliceAddress)
        val upload = manager.createPreKeyUpload(5)

        assertEquals(5, upload.oneTimePreKeys.size)
        assertTrue(upload.signedPreKey.signature != null)
        assertTrue(upload.kyberPreKey.signature != null)
        upload.oneTimePreKeys.forEach { key ->
            assertTrue(manager.store.containsPreKey(key.id))
        }
    }

    @Test
    fun safetyNumberIsIdenticalOnBothDevices() {
        val alice = manager(aliceAddress)
        val bob = manager(bobAddress)
        alice.processPreKeyBundle(bobAddress, bob.createPreKeyBundle())
        bob.decrypt(aliceAddress, alice.encrypt(bobAddress, "x".toByteArray()))

        val aliceView = alice.safetyNumber(bobAddress)
        val bobView = bob.safetyNumber(aliceAddress)
        assertTrue(aliceView.matches(bobView))
        assertEquals(60, aliceView.displayText.filter { it.isDigit() }.length)
        assertTrue(aliceView.scannable.isNotEmpty())
    }

    @Test
    fun changedIdentityBlocksSendingUntilVerifiedThroughStore() {
        val alice = manager(aliceAddress)
        val originalBob = manager(bobAddress)
        alice.processPreKeyBundle(bobAddress, originalBob.createPreKeyBundle())

        // Bob reinstalls and gets a new identity key. Alice receives the new
        // bundle from the server and libsignal reports the replacement through
        // IdentityKeyStore.saveIdentity.
        val reinstalledBob = manager(bobAddress)
        val changed = alice.processPreKeyBundle(
            bobAddress,
            reinstalledBob.createPreKeyBundle(),
        )
        assertTrue(changed)
        assertTrue(alice.store.isKeyChangePending(bobAddress))
        assertFalse(alice.store.isIdentityVerified(bobAddress))

        val change = alice.store.keyChange(bobAddress)
        assertNotNull(change)
        assertFalse(change!!.verified)
        assertNotEquals(change.oldKey.toList(), change.newKey.toList())

        assertThrows(KeyChangePendingException::class.java) {
            alice.encrypt(bobAddress, "must not send".toByteArray())
        }

        alice.markVerified(bobAddress)
        assertFalse(alice.store.isKeyChangePending(bobAddress))
        val message = alice.encrypt(bobAddress, "after verification".toByteArray())
        assertEquals(CiphertextMessage.PREKEY_TYPE, message.type)
        assertEquals(
            "after verification",
            String(reinstalledBob.decrypt(aliceAddress, message)),
        )
    }

    @Test
    fun verifiedIdentityStaysUsableForSubsequentMessages() {
        val alice = manager(aliceAddress)
        val bob = manager(bobAddress)
        alice.processPreKeyBundle(bobAddress, bob.createPreKeyBundle())
        val first = alice.encrypt(bobAddress, "one".toByteArray())
        bob.decrypt(aliceAddress, first)
        alice.markVerified(bobAddress)
        val second = alice.encrypt(bobAddress, "two".toByteArray())
        assertEquals("two", String(bob.decrypt(aliceAddress, second)))
    }

    @Test
    fun sendingWithoutSessionFailsClosed() {
        val alice = manager(aliceAddress)
        assertThrows(UnknownSessionException::class.java) {
            alice.encrypt(bobAddress, "no session".toByteArray())
        }
    }

    @Test
    fun firstMessageIsPreKeyAndConsumesKyberPreKeyMaterial() {
        val alice = manager(aliceAddress)
        val bob = manager(bobAddress)
        val bundle = bob.createPreKeyBundle()
        assertEquals(1, bob.store.loadSignedPreKeys().size)
        assertEquals(1, bob.store.loadKyberPreKeys().size)
        assertTrue(bobBundleHasKyber(bundle))
        alice.processPreKeyBundle(bobAddress, bundle)
        val first = alice.encrypt(bobAddress, "pq".toByteArray())
        bob.decrypt(aliceAddress, first)
        // The official implementation marks the consumed Kyber prekey; the
        // store must reflect that so it can be rotated/replenished.
        val kyberId = bob.store.loadKyberPreKeys().first().id
        assertTrue(bob.store.hasKyberPreKeyBeenUsed(kyberId))
    }

    private fun bobBundleHasKyber(bundle: org.signal.libsignal.protocol.state.PreKeyBundle): Boolean =
        bundle.kyberPreKey != null && bundle.kyberPreKeySignature.isNotEmpty()
}
