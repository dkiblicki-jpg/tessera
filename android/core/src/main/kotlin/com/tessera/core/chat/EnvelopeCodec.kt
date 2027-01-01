package com.tessera.core.chat

import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.util.Base64

/**
 * Versioned client-envelope frame. It is deliberately small and strict:
 * unknown versions/kinds, malformed UUIDs, invalid Signal ciphertext types and
 * oversized frames are rejected before any crypto or persistence.
 */
object EnvelopeCodec {
    const val VERSION = 1
    const val KIND_MESSAGE = "message"
    const val MAX_BYTES = 1_048_576
    const val CIPHERTEXT_WHISPER = 2
    const val CIPHERTEXT_PREKEY = 3

    private val UUID_PATTERN = Regex(
        "^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
        RegexOption.IGNORE_CASE,
    )
    private val ROUTING_ID_PATTERN = Regex("^[A-Za-z0-9_-]{22}$")
    private val ADDRESS_PATTERN = Regex(
        "^[a-z0-9][a-z0-9._-]{1,30}[a-z0-9]@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}$",
    )
    private val encoder = Base64.getUrlEncoder().withoutPadding()

    fun encode(frame: EnvelopeFrame): ByteArray {
        validate(frame)
        val json = JSONObject()
            .put("v", VERSION)
            .put("kind", KIND_MESSAGE)
            .put(
                "from",
                JSONObject()
                    .put("account_id", frame.senderAccountId)
                    .put("device_uuid", frame.senderDeviceUuid)
                    .put("signal_device_id", frame.senderSignalDeviceId)
                    .put("routing_id", frame.senderRoutingId)
                    .apply {
                        frame.senderAddress?.let { put("address", it) }
                    },
            )
            .put("sent_at", frame.sentAt)
            .put(
                "signal",
                JSONObject()
                    .put("type", frame.ciphertextType)
                    .put("ciphertext", encoder.encodeToString(frame.ciphertext)),
            )
        val bytes = json.toString().toByteArray(StandardCharsets.UTF_8)
        if (bytes.size > MAX_BYTES) throw EnvelopeFormatException("envelope too large")
        return bytes
    }

    fun decode(bytes: ByteArray): EnvelopeFrame {
        if (bytes.isEmpty() || bytes.size > MAX_BYTES) {
            throw EnvelopeFormatException("invalid envelope size")
        }
        val json = try {
            JSONObject(String(bytes, StandardCharsets.UTF_8))
        } catch (_: Exception) {
            throw EnvelopeFormatException("invalid envelope JSON")
        }
        if (json.optInt("v", -1) != VERSION) {
            throw EnvelopeFormatException("unsupported envelope version")
        }
        if (json.optString("kind") != KIND_MESSAGE) {
            throw EnvelopeFormatException("unsupported envelope kind")
        }
        val from = json.optJSONObject("from")
            ?: throw EnvelopeFormatException("missing sender block")
        val signal = json.optJSONObject("signal")
            ?: throw EnvelopeFormatException("missing signal block")
        val ciphertextText = signal.optString("ciphertext")
        val ciphertext = try {
            Base64.getUrlDecoder().decode(ciphertextText)
        } catch (_: Exception) {
            throw EnvelopeFormatException("invalid ciphertext encoding")
        }
        val frame = EnvelopeFrame(
            senderAccountId = from.optString("account_id"),
            senderDeviceUuid = from.optString("device_uuid"),
            senderSignalDeviceId = from.optInt("signal_device_id", -1),
            senderRoutingId = from.optString("routing_id"),
            sentAt = json.optLong("sent_at", -1),
            ciphertextType = signal.optInt("type", -1),
            ciphertext = ciphertext,
            senderAddress = if (from.has("address") && !from.isNull("address")) {
                from.optString("address")
            } else {
                null
            },
        )
        validate(frame)
        return frame
    }

    private fun validate(frame: EnvelopeFrame) {
        if (!UUID_PATTERN.matches(frame.senderAccountId)) {
            throw EnvelopeFormatException("invalid sender account id")
        }
        if (!UUID_PATTERN.matches(frame.senderDeviceUuid)) {
            throw EnvelopeFormatException("invalid sender device id")
        }
        if (!ROUTING_ID_PATTERN.matches(frame.senderRoutingId)) {
            throw EnvelopeFormatException("invalid sender routing id")
        }
        if (frame.senderSignalDeviceId !in 1..127) {
            throw EnvelopeFormatException("invalid sender signal device id")
        }
        if (frame.sentAt <= 0) {
            throw EnvelopeFormatException("invalid sent_at")
        }
        if (frame.senderAddress != null &&
            !ADDRESS_PATTERN.matches(frame.senderAddress)
        ) {
            throw EnvelopeFormatException("invalid sender address")
        }
        if (frame.ciphertextType != CIPHERTEXT_WHISPER &&
            frame.ciphertextType != CIPHERTEXT_PREKEY
        ) {
            throw EnvelopeFormatException("unsupported ciphertext type")
        }
        if (frame.ciphertext.isEmpty() || frame.ciphertext.size > MAX_BYTES) {
            throw EnvelopeFormatException("invalid ciphertext size")
        }
    }
}
