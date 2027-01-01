package com.tessera.core.chat

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class EnvelopeCodecTest {
    private val frame = EnvelopeFrame(
        senderAccountId = "11111111-1111-4111-8111-111111111111",
        senderDeviceUuid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        senderSignalDeviceId = 1,
        senderRoutingId = "AAAAAAAAAAAAAAAAAAAAAA",
        sentAt = 1_700_000_000_000,
        ciphertextType = EnvelopeCodec.CIPHERTEXT_PREKEY,
        ciphertext = byteArrayOf(1, 2, 3, 4),
    )

    @Test
    fun roundTripsStrictFrame() {
        val decoded = EnvelopeCodec.decode(EnvelopeCodec.encode(frame))
        assertEquals(frame.senderAccountId, decoded.senderAccountId)
        assertEquals(frame.senderDeviceUuid, decoded.senderDeviceUuid)
        assertEquals(frame.senderSignalDeviceId, decoded.senderSignalDeviceId)
        assertEquals(frame.senderRoutingId, decoded.senderRoutingId)
        assertEquals(frame.sentAt, decoded.sentAt)
        assertEquals(frame.ciphertextType, decoded.ciphertextType)
        assertArrayEquals(frame.ciphertext, decoded.ciphertext)
    }

    @Test
    fun roundTripsRemoteSenderAddressAndRejectsInvalidAddress() {
        val remote = frame.copy(senderAddress = "alice@org.example")
        val decoded = EnvelopeCodec.decode(EnvelopeCodec.encode(remote))
        assertEquals("alice@org.example", decoded.senderAddress)
        assertThrows(EnvelopeFormatException::class.java) {
            EnvelopeCodec.encode(remote.copy(senderAddress = "not-an-address"))
        }
    }

    @Test
    fun rejectsUnknownVersionAndKind() {
        val encoded = EnvelopeCodec.encode(frame)
        val json = JSONObject(String(encoded, Charsets.UTF_8))
        json.put("v", 2)
        assertThrows(EnvelopeFormatException::class.java) {
            EnvelopeCodec.decode(json.toString().toByteArray())
        }
        val otherKind = JSONObject(String(encoded, Charsets.UTF_8)).put("kind", "receipt")
        assertThrows(EnvelopeFormatException::class.java) {
            EnvelopeCodec.decode(otherKind.toString().toByteArray())
        }
    }

    @Test
    fun rejectsInvalidRoutingSignalAddressAndUnsupportedCiphertext() {
        assertThrows(EnvelopeFormatException::class.java) {
            EnvelopeCodec.encode(frame.copy(senderRoutingId = "short"))
        }
        assertThrows(EnvelopeFormatException::class.java) {
            EnvelopeCodec.encode(frame.copy(senderSignalDeviceId = 128))
        }
        assertThrows(EnvelopeFormatException::class.java) {
            EnvelopeCodec.encode(frame.copy(ciphertextType = 1))
        }
        assertThrows(EnvelopeFormatException::class.java) {
            EnvelopeCodec.encode(frame.copy(ciphertext = ByteArray(0)))
        }
    }
}
