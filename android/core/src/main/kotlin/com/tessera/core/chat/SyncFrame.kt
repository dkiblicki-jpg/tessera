package com.tessera.core.chat

import org.json.JSONArray
import org.json.JSONObject

internal const val SYNC_PREFIX = "__TESSERA_SYNC_V1__\n"

/**
 * An E2EE control frame sent by one of the user's own devices to another.
 * It carries a sent-message copy so device B can show what device A sent.
 * It must never be accepted from a different account: ChatTransport checks
 * the authenticated sender account before decoding.
 */
data class SyncFrame(
    val messageId: String,
    val conversation: ChatPeer,
    val body: String,
    val sentAt: Long,
)

object SyncCodec {
    fun encode(frame: SyncFrame): String {
        require(frame.messageId.isNotBlank()) { "sync message id is required" }
        require(frame.body.isNotEmpty()) { "sync body is empty" }
        require(frame.sentAt >= 0) { "sync sentAt is invalid" }
        val json = JSONObject()
            .put("v", 1)
            .put("message_id", frame.messageId)
            .put("conversation", peerToJson(frame.conversation))
            .put("body", frame.body)
            .put("sent_at", frame.sentAt)
        return SYNC_PREFIX + json.toString()
    }

    /** Returns null when the body is not a sync frame; invalid sync is an error. */
    fun decode(body: String): SyncFrame? {
        if (!body.startsWith(SYNC_PREFIX)) return null
        val json = JSONObject(body.removePrefix(SYNC_PREFIX))
        if (json.optInt("v", 0) != 1) {
            throw EnvelopeFormatException("unsupported sync version")
        }
        val messageId = json.getString("message_id")
        require(messageId.isNotBlank()) { "sync message id is required" }
        val bodyText = json.getString("body")
        require(bodyText.isNotEmpty()) { "sync body is empty" }
        val sentAt = json.getLong("sent_at")
        require(sentAt >= 0) { "sync sentAt is invalid" }
        val conversation = peerFromJson(json.getJSONObject("conversation"))
        return SyncFrame(messageId, conversation, bodyText, sentAt)
    }

    internal fun peerToJson(peer: ChatPeer): JSONObject = JSONObject()
        .put("account_id", peer.accountId)
        .put("device_uuid", peer.deviceUuid)
        .put("signal_device_id", peer.signalDeviceId)
        .put("routing_id", peer.routingId)
        .apply { peer.remoteAddress?.let { put("remote_address", it) } }
        .put(
            "other_devices",
            JSONArray().also { array ->
                peer.otherDevices.forEach { other ->
                    array.put(
                        JSONObject()
                            .put("account_id", other.accountId)
                            .put("device_uuid", other.deviceUuid)
                            .put("signal_device_id", other.signalDeviceId)
                            .put("routing_id", other.routingId)
                            .apply {
                                other.remoteAddress?.let { put("remote_address", it) }
                            },
                    )
                }
            },
        )

    internal fun peerFromJson(json: JSONObject): ChatPeer {
        val signalDeviceId = json.getInt("signal_device_id")
        require(signalDeviceId in 1..127) { "sync signal device id is invalid" }
        val others = json.optJSONArray("other_devices") ?: JSONArray()
        val otherDevices = (0 until others.length()).map { index ->
            val item = others.getJSONObject(index)
            val id = item.getInt("signal_device_id")
            require(id in 1..127) { "sync other signal device id is invalid" }
            ChatPeer(
                accountId = item.getString("account_id"),
                deviceUuid = item.getString("device_uuid"),
                signalDeviceId = id,
                routingId = item.getString("routing_id"),
                remoteAddress = item.optString("remote_address")
                    .takeIf { it.isNotBlank() },
            )
        }
        return ChatPeer(
            accountId = json.getString("account_id"),
            deviceUuid = json.getString("device_uuid"),
            signalDeviceId = signalDeviceId,
            routingId = json.getString("routing_id"),
            otherDevices = otherDevices,
            remoteAddress = json.optString("remote_address").takeIf { it.isNotBlank() },
        )
    }
}
