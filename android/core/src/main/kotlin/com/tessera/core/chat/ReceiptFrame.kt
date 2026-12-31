package com.tessera.core.chat

import org.json.JSONObject

internal const val RECEIPT_PREFIX = "__TESSERA_RECEIPT_V1__\n"

/**
 * Delivery/read receipt carried inside a Signal message. It is accepted only
 * from the conversation peer and only updates the sender's outgoing message.
 */
data class ReceiptFrame(
    val messageId: String,
    val state: String,
)

object ReceiptCodec {
    private val uuidPattern = Regex(
        "^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
        RegexOption.IGNORE_CASE,
    )

    fun encode(frame: ReceiptFrame): String {
        require(uuidPattern.matches(frame.messageId)) { "invalid receipt message id" }
        require(frame.state == "delivered" || frame.state == "read") {
            "invalid receipt state"
        }
        return RECEIPT_PREFIX + JSONObject()
            .put("v", 1)
            .put("message_id", frame.messageId)
            .put("state", frame.state)
            .toString()
    }

    /** Returns null when the body is not a receipt; malformed receipt is an error. */
    fun decode(body: String): ReceiptFrame? {
        if (!body.startsWith(RECEIPT_PREFIX)) return null
        val json = JSONObject(body.removePrefix(RECEIPT_PREFIX))
        if (json.optInt("v", 0) != 1) {
            throw EnvelopeFormatException("unsupported receipt version")
        }
        val messageId = json.getString("message_id")
        require(uuidPattern.matches(messageId)) { "invalid receipt message id" }
        val state = json.getString("state")
        require(state == "delivered" || state == "read") { "invalid receipt state" }
        return ReceiptFrame(messageId, state)
    }
}
