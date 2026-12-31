package com.tessera.core.chat

import com.tessera.core.attachment.AttachmentCipher
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.util.Base64
import java.util.UUID

/**
 * One attachment chunk carried inside a Signal message. The outer relay
 * envelope is still opaque; the manifest key, file id and AES-GCM chunk are
 * protected by the Signal ratchet. Every chunk repeats the manifest so chunks
 * can be stored and verified independently; the manifest is bound to the
 * recipient device via AttachmentCipher AAD.
 */
data class AttachmentChunkFrame(
    val messageId: String,
    val fileId: ByteArray,
    val fileName: String?,
    val mimeType: String?,
    val sha256: ByteArray,
    val plaintextSize: Long,
    val chunkCount: Int,
    val chunkSize: Int,
    val recipientDevice: String,
    val fileKey: ByteArray,
    val index: Int,
    val ciphertext: ByteArray,
    /**
     * Set only for a self-device attachment sync: the conversation peer to
     * which the sending device sent this file. Receivers accept it only from
     * their own authenticated account.
     */
    val syncConversation: ChatPeer? = null,
)

class AttachmentFormatException(message: String) : IllegalArgumentException(message)

object AttachmentCodec {
    const val PREFIX = "__TESSERA_ATTACHMENT_V1__\n"
    const val MAX_TRANSPORT_BYTES: Int = 4 * 1024 * 1024
    const val MAX_CHUNKS: Int = 16
    private const val MAX_NAME = 255
    private const val MAX_MIME = 127

    private val encoder = Base64.getUrlEncoder().withoutPadding()
    private val uuidPattern = Regex(
        "^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
        RegexOption.IGNORE_CASE,
    )

    fun encode(frame: AttachmentChunkFrame): String {
        validate(frame)
        val json = JSONObject()
            .put("v", 1)
            .put("message_id", frame.messageId)
            .put("file_id", encoder.encodeToString(frame.fileId))
            .put("file_name", frame.fileName ?: JSONObject.NULL)
            .put("mime_type", frame.mimeType ?: JSONObject.NULL)
            .put("sha256", encoder.encodeToString(frame.sha256))
            .put("plaintext_size", frame.plaintextSize)
            .put("chunk_count", frame.chunkCount)
            .put("chunk_size", frame.chunkSize)
            .put("recipient_device", frame.recipientDevice)
            .put("file_key", encoder.encodeToString(frame.fileKey))
            .put("index", frame.index)
            .put("ciphertext", encoder.encodeToString(frame.ciphertext))
        frame.syncConversation?.let {
            json.put("sync_conversation", SyncCodec.peerToJson(it))
        }
        return PREFIX + json.toString()
    }

    /** Returns null for a normal text message; throws for malformed attachment frames. */
    fun decode(text: String): AttachmentChunkFrame? {
        if (!text.startsWith(PREFIX)) return null
        val json = try {
            JSONObject(text.removePrefix(PREFIX))
        } catch (_: Exception) {
            throw AttachmentFormatException("invalid attachment JSON")
        }
        if (json.optInt("v", -1) != 1) throw AttachmentFormatException("unsupported attachment version")
        val frame = AttachmentChunkFrame(
            messageId = json.optString("message_id"),
            fileId = decodeBytes(json, "file_id", 16),
            fileName = if (json.isNull("file_name")) null else json.optString("file_name"),
            mimeType = if (json.isNull("mime_type")) null else json.optString("mime_type"),
            sha256 = decodeBytes(json, "sha256", 32),
            plaintextSize = json.optLong("plaintext_size", -1),
            chunkCount = json.optInt("chunk_count", -1),
            chunkSize = json.optInt("chunk_size", -1),
            recipientDevice = json.optString("recipient_device"),
            fileKey = decodeBytes(json, "file_key", 32),
            index = json.optInt("index", -1),
            ciphertext = decodeBytes(json, "ciphertext", -1),
            syncConversation = json.optJSONObject("sync_conversation")?.let {
                SyncCodec.peerFromJson(it)
            },
        )
        validate(frame)
        return frame
    }

    private fun validate(frame: AttachmentChunkFrame) {
        if (!uuidPattern.matches(frame.messageId)) {
            throw AttachmentFormatException("invalid attachment message id")
        }
        if (frame.fileId.size != 16) throw AttachmentFormatException("invalid file id")
        if (frame.fileKey.size != 32) throw AttachmentFormatException("invalid file key")
        if (frame.sha256.size != 32) throw AttachmentFormatException("invalid file digest")
        if (!uuidPattern.matches(frame.recipientDevice)) {
            throw AttachmentFormatException("invalid recipient device")
        }
        if (frame.fileName != null && frame.fileName.length > MAX_NAME) {
            throw AttachmentFormatException("file name too long")
        }
        if (frame.fileName != null &&
            frame.fileName.any { it.code < 0x20 || it == '/' || it == '\\' }
        ) {
            throw AttachmentFormatException("unsafe file name")
        }
        if (frame.mimeType != null && frame.mimeType.length > MAX_MIME) {
            throw AttachmentFormatException("mime type too long")
        }
        if (frame.mimeType != null && frame.mimeType.any { it.code < 0x20 }) {
            throw AttachmentFormatException("unsafe mime type")
        }
        if (frame.plaintextSize <= 0 || frame.plaintextSize > MAX_TRANSPORT_BYTES) {
            throw AttachmentFormatException("invalid attachment size")
        }
        if (frame.chunkCount !in 1..MAX_CHUNKS) {
            throw AttachmentFormatException("invalid chunk count")
        }
        if (frame.index !in 0 until frame.chunkCount) {
            throw AttachmentFormatException("invalid chunk index")
        }
        if (frame.chunkSize != AttachmentCipher.CHUNK_SIZE) {
            throw AttachmentFormatException("invalid chunk size")
        }
        if (frame.ciphertext.size < 29 || frame.ciphertext.size > AttachmentCipher.CHUNK_SIZE + 64) {
            throw AttachmentFormatException("invalid chunk ciphertext")
        }
    }

    private fun decodeBytes(json: JSONObject, field: String, expected: Int): ByteArray {
        val text = json.optString(field)
        val bytes = try {
            Base64.getUrlDecoder().decode(text)
        } catch (_: Exception) {
            throw AttachmentFormatException("invalid $field encoding")
        }
        if (expected >= 0 && bytes.size != expected) {
            throw AttachmentFormatException("invalid $field length")
        }
        return bytes
    }
}
