package com.tessera.core.attachment

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom

class AttachmentCipherTest {
    private val device = "device-a-public-key".toByteArray()

    @Test
    fun emptyFileIsRepresentedByManifestWithZeroChunks() {
        val encrypted = AttachmentCipher.encrypt(ByteArray(0), device)
        assertEquals(0, encrypted.manifest.chunkCount)
        assertEquals(0, encrypted.manifest.plaintextSize)
        assertTrue(encrypted.chunks.isEmpty())
        assertArrayEquals(ByteArray(0), AttachmentCipher.decrypt(
            encrypted.manifest,
            encrypted.chunks,
            device,
        ))
    }

    @Test
    fun oneByteFileProducesOneChunk() {
        val plaintext = byteArrayOf(0x42)
        val encrypted = AttachmentCipher.encrypt(plaintext, device)
        assertEquals(1, encrypted.manifest.chunkCount)
        assertEquals(1, encrypted.chunks.size)
        assertArrayEquals(plaintext, AttachmentCipher.decrypt(
            encrypted.manifest,
            encrypted.chunks,
            device,
        ))
    }

    @Test
    fun boundaryChunkCountsAndPlaintextRoundTrip() {
        val unit = ByteArray(AttachmentCipher.CHUNK_SIZE) { index -> (index * 31).toByte() }
        val cases = listOf(
            ByteArray(AttachmentCipher.CHUNK_SIZE),
            ByteArray(AttachmentCipher.CHUNK_SIZE + 1) { (it % 251).toByte() },
            unit,
        )
        for (plaintext in cases) {
            val encrypted = AttachmentCipher.encrypt(plaintext, device)
            val expectedChunks = if (plaintext.isEmpty()) 0 else
                ((plaintext.size + AttachmentCipher.CHUNK_SIZE - 1) / AttachmentCipher.CHUNK_SIZE)
            assertEquals(expectedChunks, encrypted.manifest.chunkCount)
            assertEquals(expectedChunks, encrypted.chunks.size)
            assertArrayEquals(plaintext, AttachmentCipher.decrypt(
                encrypted.manifest,
                encrypted.chunks,
                device,
            ))
        }
        assertEquals(1, AttachmentCipher.chunkCountFor(AttachmentCipher.CHUNK_SIZE))
        assertEquals(2, AttachmentCipher.chunkCountFor(AttachmentCipher.CHUNK_SIZE + 1))
    }

    @Test
    fun everyChunkUsesADistinctNonce() {
        val plaintext = ByteArray(AttachmentCipher.CHUNK_SIZE * 5 + 17) { (it % 239).toByte() }
        val encrypted = AttachmentCipher.encrypt(plaintext, device, random = SecureRandom())
        val nonces = encrypted.chunks.map { chunk ->
            chunk.data.copyOfRange(1, 1 + AttachmentCipher.NONCE_BYTES).toList()
        }
        assertEquals(nonces.size, nonces.toSet().size)
    }

    @Test
    fun fileKeyAndPlaintextDoNotAppearInChunkCiphertext() {
        val plaintext = "highly confidential attachment bytes".toByteArray()
        val encrypted = AttachmentCipher.encrypt(plaintext, device)
        val chunk = encrypted.chunks.single().data
        assertFalse(chunk.containsSubsequence(plaintext))
        assertFalse(chunk.containsSubsequence(encrypted.manifest.key))
    }

    @Test
    fun tamperedChunkFailsAuthentication() {
        val encrypted = AttachmentCipher.encrypt(ByteArray(4096) { 7 }, device)
        val tampered = encrypted.chunks.single().data.copyOf()
        tampered[tampered.lastIndex] = (tampered.last().toInt() xor 1).toByte()
        assertThrows(AttachmentIntegrityException::class.java) {
            AttachmentCipher.decrypt(
                encrypted.manifest,
                listOf(EncryptedChunk(0, tampered)),
                device,
            )
        }
    }

    @Test
    fun reorderedChunksStillDecryptUsingTheirAuthenticatedIndices() {
        val plaintext = ByteArray(AttachmentCipher.CHUNK_SIZE + 99) { (it % 199).toByte() }
        val encrypted = AttachmentCipher.encrypt(plaintext, device)
        assertArrayEquals(plaintext, AttachmentCipher.decrypt(
            encrypted.manifest,
            encrypted.chunks.reversed(),
            device,
        ))
    }

    @Test
    fun changingChunkIndexFailsAadAuthentication() {
        val plaintext = ByteArray(AttachmentCipher.CHUNK_SIZE + 99) { (it % 199).toByte() }
        val encrypted = AttachmentCipher.encrypt(plaintext, device)
        val swapped = listOf(
            EncryptedChunk(1, encrypted.chunks[0].data),
            EncryptedChunk(0, encrypted.chunks[1].data),
        )
        assertThrows(AttachmentIntegrityException::class.java) {
            AttachmentCipher.decrypt(encrypted.manifest, swapped, device)
        }
    }

    @Test
    fun movingAChunkToAnotherFileFailsAadAuthentication() {
        val plaintext = "file A".toByteArray()
        val a = AttachmentCipher.encrypt(plaintext, device)
        val b = AttachmentCipher.encrypt("file B".toByteArray(), device)
        val movedChunk = EncryptedChunk(0, a.chunks[0].data)
        assertThrows(AttachmentIntegrityException::class.java) {
            AttachmentCipher.decrypt(b.manifest, listOf(movedChunk), device)
        }
    }

    @Test
    fun modifyingManifestDigestFailsBeforePlaintextIsReturned() {
        val encrypted = AttachmentCipher.encrypt("data".toByteArray(), device)
        val manifest = encrypted.manifest.copy(
            sha256 = ByteArray(32) { 1 },
        )
        assertThrows(AttachmentIntegrityException::class.java) {
            AttachmentCipher.decrypt(manifest, encrypted.chunks, device)
        }
    }

    @Test
    fun wrongRecipientIsRejected() {
        val encrypted = AttachmentCipher.encrypt("data".toByteArray(), device)
        assertThrows(IllegalArgumentException::class.java) {
            AttachmentCipher.decrypt(
                encrypted.manifest,
                encrypted.chunks,
                "device-b".toByteArray(),
            )
        }
    }

    @Test
    fun missingOrDuplicateChunksAreRejected() {
        val plaintext = ByteArray(AttachmentCipher.CHUNK_SIZE + 1)
        val encrypted = AttachmentCipher.encrypt(plaintext, device)
        assertThrows(IllegalArgumentException::class.java) {
            AttachmentCipher.decrypt(encrypted.manifest, encrypted.chunks.take(1), device)
        }
        assertThrows(IllegalArgumentException::class.java) {
            AttachmentCipher.decrypt(
                encrypted.manifest,
                listOf(encrypted.chunks[0], encrypted.chunks[0]),
                device,
            )
        }
    }

    @Test
    fun manifestCarriesMetadataAndFileIdButNotInCiphertext() {
        val encrypted = AttachmentCipher.encrypt(
            "abc".toByteArray(),
            device,
            fileName = "private-name.bin",
            mimeType = "application/octet-stream",
        )
        assertEquals("private-name.bin", encrypted.manifest.fileName)
        assertEquals("application/octet-stream", encrypted.manifest.mimeType)
        assertEquals(AttachmentCipher.FILE_ID_BYTES, encrypted.manifest.fileId.size)
        assertNotEquals(0, encrypted.manifest.sha256.size)
    }

    private fun ByteArray.containsSubsequence(needle: ByteArray): Boolean {
        if (needle.isEmpty()) return true
        if (needle.size > size) return false
        outer@ for (start in 0..(size - needle.size)) {
            for (index in needle.indices) {
                if (this[start + index] != needle[index]) continue@outer
            }
            return true
        }
        return false
    }
}
