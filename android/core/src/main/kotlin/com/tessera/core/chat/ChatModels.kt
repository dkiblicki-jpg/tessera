package com.tessera.core.chat

import com.tessera.core.auth.PreKeyBundleView
import com.tessera.core.retention.ConversationSummary
import com.tessera.core.retention.LocalAttachment
import com.tessera.core.retention.LocalAttachmentCopy
import com.tessera.core.retention.LocalChunk
import com.tessera.core.retention.LocalHistory
import com.tessera.core.retention.LocalMessage

data class ChatPeer(
    val accountId: String,
    val deviceUuid: String,
    val signalDeviceId: Int,
    val routingId: String,
    /**
     * Bundle returned by manual resolve. The first send uses it so the
     * one-time prekey consumed by resolve is not discarded; it is never
     * persisted.
     */
    val preKeyBundle: PreKeyBundleView? = null,
    /** Other active devices of the same recipient account. */
    val otherDevices: List<ChatPeer> = emptyList(),
    /** Set for a contact in another organization (localpart@domain). */
    val remoteAddress: String? = null,
) {
    /** Signal session name; remote contacts are namespaced by address. */
    val signalAccountId: String get() = remoteAddress ?: accountId

    /** Stable local conversation key; remote contacts are namespaced by address. */
    val conversationKey: String get() = remoteAddress ?: accountId
}

/** The only local-history operations chat orchestration needs. */
interface ChatHistory {
    fun insertMessage(
        id: String,
        conversationId: String,
        direction: String,
        body: String,
        sentAt: Long,
        receivedAt: Long,
        status: String,
    ): Long

    fun loadMessages(conversationId: String, now: Long): List<LocalMessage>

    fun getMessage(id: String): LocalMessage?

    fun listConversations(now: Long): List<ConversationSummary>

    fun updateMessageStatus(id: String, status: String)

    fun insertAttachmentCopy(copy: LocalAttachmentCopy)

    fun attachmentCopies(messageId: String): List<LocalAttachmentCopy>

    fun insertAttachment(
        id: String,
        messageId: String,
        fileId: ByteArray,
        chunkCount: Int,
        plaintextSize: Long,
        expiresAt: Long,
        fileName: String?,
        mimeType: String?,
        fileKey: ByteArray?,
        ownerDevice: String?,
        sha256: ByteArray?,
    )

    fun insertChunk(
        fileId: ByteArray,
        index: Int,
        ciphertext: ByteArray,
        expiresAt: Long,
    )

    fun attachmentForMessage(messageId: String): LocalAttachment?

    fun chunks(fileId: ByteArray): List<LocalChunk>
}

/** Thin adapter over the SQLCipher-backed LocalHistory. */
class LocalChatHistory(private val history: LocalHistory) : ChatHistory {
    override fun insertMessage(
        id: String,
        conversationId: String,
        direction: String,
        body: String,
        sentAt: Long,
        receivedAt: Long,
        status: String,
    ): Long = history.insertMessage(
        id = id,
        conversationId = conversationId,
        direction = direction,
        body = body,
        sentAt = sentAt,
        receivedAt = receivedAt,
        status = status,
    )

    override fun loadMessages(conversationId: String, now: Long): List<LocalMessage> =
        history.loadMessages(conversationId, now)

    override fun getMessage(id: String): LocalMessage? = history.getMessage(id)

    override fun listConversations(now: Long): List<ConversationSummary> =
        history.listConversations(now)

    override fun updateMessageStatus(id: String, status: String) =
        history.updateMessageStatus(id, status)

    override fun insertAttachmentCopy(copy: LocalAttachmentCopy) =
        history.insertAttachmentCopy(copy)

    override fun attachmentCopies(messageId: String): List<LocalAttachmentCopy> =
        history.attachmentCopies(messageId)

    override fun insertAttachment(
        id: String,
        messageId: String,
        fileId: ByteArray,
        chunkCount: Int,
        plaintextSize: Long,
        expiresAt: Long,
        fileName: String?,
        mimeType: String?,
        fileKey: ByteArray?,
        ownerDevice: String?,
        sha256: ByteArray?,
    ) = history.insertAttachment(
        id = id,
        messageId = messageId,
        fileId = fileId,
        chunkCount = chunkCount,
        plaintextSize = plaintextSize,
        expiresAt = expiresAt,
        fileName = fileName,
        mimeType = mimeType,
        fileKey = fileKey,
        ownerDevice = ownerDevice,
        sha256 = sha256,
    )

    override fun insertChunk(
        fileId: ByteArray,
        index: Int,
        ciphertext: ByteArray,
        expiresAt: Long,
    ) = history.insertChunk(fileId, index, ciphertext, expiresAt)

    override fun attachmentForMessage(messageId: String): LocalAttachment? =
        history.attachmentForMessage(messageId)

    override fun chunks(fileId: ByteArray): List<LocalChunk> = history.chunks(fileId)
}

/**
 * Sender address and Signal ciphertext carried inside the relay's opaque
 * ciphertext field. This is not sealed sender: the relay can technically parse
 * it, but it must treat the field as opaque and must not persist/log the
 * sender. The recipient authenticates the address against the account/device
 * directory before displaying plaintext.
 */
data class EnvelopeFrame(
    val senderAccountId: String,
    val senderDeviceUuid: String,
    val senderSignalDeviceId: Int,
    val senderRoutingId: String,
    val sentAt: Long,
    val ciphertextType: Int,
    val ciphertext: ByteArray,
    /** Present only for cross-organization frames, used for remote identity lookup. */
    val senderAddress: String? = null,
)

data class ReceivedChatMessage(
    val id: String,
    val peer: ChatPeer,
    val body: String,
    val sentAt: Long,
    val receivedAt: Long,
    val duplicate: Boolean,
    val keyChanged: Boolean,
)

data class ChatReceiveFailure(
    val envelopeId: String,
    val kind: String,
)

data class ChatReceiveResult(
    val messages: List<ReceivedChatMessage>,
    val failures: List<ChatReceiveFailure>,
    /** Conversation peers discovered through trusted self-device sync. */
    val peers: List<ChatPeer> = emptyList(),
)

class EnvelopeFormatException(message: String) : IllegalArgumentException(message)

class SenderIdentityMismatchException(message: String) : SecurityException(message)

class PeerBundleMismatchException(message: String) : SecurityException(message)
