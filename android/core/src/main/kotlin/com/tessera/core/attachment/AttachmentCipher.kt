package com.tessera.core.attachment

import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Client-side attachment encryption.
 *
 * The file key is generated with the platform CSPRNG for each file and is
 * returned only inside [AttachmentManifest]. The manifest and its key must be
 * sent inside an E2EE message; this class never writes a manifest or a
 * plaintext file to disk. Chunks are AES-256-GCM ciphertexts. The AAD binds
 * file id, chunk index, chunk count and recipient device, so reordering or
 * moving a chunk to another file/recipient fails authentication.
 *
 * There is deliberately no custom KDF, ratchet or MAC: AES-GCM is provided by
 * the JCA provider; libsignal is used for the message-layer ratchet.
 */
object AttachmentCipher {
    const val CHUNK_SIZE: Int = 256 * 1024
    const val MAX_FILE_BYTES: Int = 25 * 1024 * 1024
    const val FILE_KEY_BYTES: Int = 32
    const val FILE_ID_BYTES: Int = 16
    const val NONCE_BYTES: Int = 12
    const val VERSION: Int = 1

    private val AAD_DOMAIN = "tessera.attachment.v1".toByteArray(Charsets.US_ASCII)
    private const val CHUNK_PREFIX_BYTES = 1 + NONCE_BYTES

    /**
     * @param ownerDevice the recipient device public key (or another stable
     * device identifier) covered by the AAD. A chunk copied to another device
     * must fail authentication.
     */
    fun encrypt(
        plaintext: ByteArray,
        ownerDevice: ByteArray,
        fileId: ByteArray = randomBytes(FILE_ID_BYTES),
        fileName: String? = null,
        mimeType: String? = null,
        random: SecureRandom = SecureRandom(),
    ): EncryptedAttachment {
        require(plaintext.size <= MAX_FILE_BYTES) {
            "attachment exceeds $MAX_FILE_BYTES bytes"
        }
        require(fileId.size == FILE_ID_BYTES) { "fileId must be $FILE_ID_BYTES bytes" }
        require(ownerDevice.isNotEmpty()) { "ownerDevice must not be empty" }

        val key = randomBytes(FILE_KEY_BYTES, random)
        val chunkCount = chunkCountFor(plaintext.size)
        val chunks = ArrayList<EncryptedChunk>(chunkCount)
        for (index in 0 until chunkCount) {
            val from = index * CHUNK_SIZE
            val to = minOf(from + CHUNK_SIZE, plaintext.size)
            val chunk = plaintext.copyOfRange(from, to)
            val aad = associatedData(fileId, ownerDevice, index, chunkCount)
            chunks += EncryptedChunk(index, encryptChunk(chunk, key, aad, random))
        }

        val manifest = AttachmentManifest(
            version = VERSION,
            fileId = fileId.copyOf(),
            key = key.copyOf(),
            sha256 = MessageDigest.getInstance("SHA-256").digest(plaintext),
            plaintextSize = plaintext.size.toLong(),
            chunkCount = chunkCount,
            chunkSize = CHUNK_SIZE,
            recipientDevice = ownerDevice.copyOf(),
            fileName = fileName,
            mimeType = mimeType,
        )
        return EncryptedAttachment(manifest, chunks)
    }

    /**
     * Decrypts chunks in any arrival order. Their indices and AAD are still
     * authenticated. The result is checked against the manifest size and
     * SHA-256 before being returned.
     */
    fun decrypt(
        manifest: AttachmentManifest,
        chunks: List<EncryptedChunk>,
        ownerDevice: ByteArray,
    ): ByteArray {
        require(manifest.version == VERSION) { "unsupported attachment version" }
        require(manifest.key.size == FILE_KEY_BYTES) { "invalid file key" }
        require(manifest.fileId.size == FILE_ID_BYTES) { "invalid file id" }
        require(manifest.chunkSize == CHUNK_SIZE) { "invalid chunk size" }
        require(ownerDevice.contentEquals(manifest.recipientDevice)) {
            "attachment is addressed to another device"
        }
        require(manifest.plaintextSize in 0..MAX_FILE_BYTES.toLong()) {
            "invalid plaintext size"
        }
        require(manifest.chunkCount == chunkCountFor(manifest.plaintextSize.toInt())) {
            "invalid chunk count"
        }
        require(chunks.size == manifest.chunkCount) { "missing or extra chunks" }

        val ordered = chunks.sortedBy { it.index }
        val output = ByteArray(manifest.plaintextSize.toInt())
        var offset = 0
        var expectedIndex = 0
        for (chunk in ordered) {
            require(chunk.index == expectedIndex) { "duplicate or out-of-range chunk index" }
            val expectedSize = expectedChunkPlaintextSize(manifest.plaintextSize.toInt(), expectedIndex)
            val aad = associatedData(
                manifest.fileId,
                ownerDevice,
                expectedIndex,
                manifest.chunkCount,
            )
            val plaintext = decryptChunk(chunk.data, manifest.key, aad)
            require(plaintext.size == expectedSize) { "invalid chunk length" }
            plaintext.copyInto(output, offset)
            offset += plaintext.size
            expectedIndex++
        }
        require(offset == output.size) { "decrypted size mismatch" }

        val digest = MessageDigest.getInstance("SHA-256").digest(output)
        if (!MessageDigest.isEqual(digest, manifest.sha256)) {
            // Do not return partial plaintext.
            output.fill(0)
            throw AttachmentIntegrityException("attachment SHA-256 mismatch")
        }
        return output
    }

    internal fun encryptChunk(
        plaintext: ByteArray,
        key: ByteArray,
        aad: ByteArray,
        random: SecureRandom,
    ): ByteArray {
        val nonce = randomBytes(NONCE_BYTES, random)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(key, "AES"),
            GCMParameterSpec(128, nonce),
        )
        cipher.updateAAD(aad)
        val ciphertext = cipher.doFinal(plaintext)
        return ByteArray(CHUNK_PREFIX_BYTES + ciphertext.size).also { out ->
            out[0] = VERSION.toByte()
            nonce.copyInto(out, 1)
            ciphertext.copyInto(out, CHUNK_PREFIX_BYTES)
        }
    }

    internal fun decryptChunk(
        chunk: ByteArray,
        key: ByteArray,
        aad: ByteArray,
    ): ByteArray {
        require(chunk.size >= CHUNK_PREFIX_BYTES + 16) { "truncated chunk" }
        require(chunk[0].toInt() == VERSION) { "unsupported chunk version" }
        val nonce = chunk.copyOfRange(1, 1 + NONCE_BYTES)
        val ciphertext = chunk.copyOfRange(CHUNK_PREFIX_BYTES, chunk.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE,
            SecretKeySpec(key, "AES"),
            GCMParameterSpec(128, nonce),
        )
        cipher.updateAAD(aad)
        return try {
            cipher.doFinal(ciphertext)
        } catch (exception: Exception) {
            throw AttachmentIntegrityException("attachment chunk authentication failed", exception)
        }
    }

    internal fun associatedData(
        fileId: ByteArray,
        ownerDevice: ByteArray,
        index: Int,
        chunkCount: Int,
    ): ByteArray {
        val buffer = ByteBuffer.allocate(
            AAD_DOMAIN.size + 4 + fileId.size + 4 + ownerDevice.size + 4 + 4,
        )
        buffer.put(AAD_DOMAIN)
        buffer.putInt(fileId.size)
        buffer.put(fileId)
        buffer.putInt(ownerDevice.size)
        buffer.put(ownerDevice)
        buffer.putInt(chunkCount)
        buffer.putInt(index)
        return buffer.array()
    }

    fun chunkCountFor(size: Int): Int {
        require(size >= 0) { "size must be non-negative" }
        return if (size == 0) 0 else (size - 1) / CHUNK_SIZE + 1
    }

    private fun expectedChunkPlaintextSize(total: Int, index: Int): Int {
        require(index in 0 until chunkCountFor(total))
        val from = index * CHUNK_SIZE
        return minOf(CHUNK_SIZE, total - from)
    }

    private fun randomBytes(size: Int, random: SecureRandom = SecureRandom()): ByteArray =
        ByteArray(size).also(random::nextBytes)
}

data class AttachmentManifest(
    val version: Int,
    val fileId: ByteArray,
    val key: ByteArray,
    val sha256: ByteArray,
    val plaintextSize: Long,
    val chunkCount: Int,
    val chunkSize: Int,
    val recipientDevice: ByteArray,
    val fileName: String?,
    val mimeType: String?,
)

data class EncryptedChunk(
    val index: Int,
    /** version || nonce || AES-GCM ciphertext+tag */
    val data: ByteArray,
)

data class EncryptedAttachment(
    val manifest: AttachmentManifest,
    val chunks: List<EncryptedChunk>,
)

class AttachmentIntegrityException(
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)
