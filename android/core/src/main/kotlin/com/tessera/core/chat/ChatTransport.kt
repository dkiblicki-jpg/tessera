package com.tessera.core.chat

import com.tessera.core.attachment.AttachmentCipher
import com.tessera.core.attachment.AttachmentManifest
import com.tessera.core.attachment.EncryptedChunk
import com.tessera.core.auth.DeviceIdentityView
import com.tessera.core.auth.OwnDevice
import com.tessera.core.auth.PreKeyDirectory
import com.tessera.core.auth.RemoteFederationTransport
import com.tessera.core.relay.EnvelopeTransport
import com.tessera.core.relay.RelayClient
import com.tessera.core.retention.ConversationSummary
import com.tessera.core.retention.LocalAttachment
import com.tessera.core.retention.LocalAttachmentCopy
import com.tessera.core.retention.LocalChunk
import com.tessera.core.retention.LocalMessage
import com.tessera.core.retention.RetentionPolicy
import com.tessera.core.signal.SafetyNumber
import com.tessera.core.signal.SignalCiphertext
import com.tessera.core.signal.SignalSessionManager
import kotlinx.coroutines.CancellationException
import org.signal.libsignal.protocol.SignalProtocolAddress
import java.nio.charset.StandardCharsets
import java.util.Base64
import java.util.UUID

/**
 * End-to-end 1:1 message orchestration over libsignal and the opaque relay.
 * It never implements Signal crypto: session establishment, PQXDH, signatures
 * and the Double Ratchet are libsignal. The sender address in the frame is
 * authenticated against the trusted account/device directory before display.
 */
class ChatTransport(
    private val directory: PreKeyDirectory,
    private val relay: EnvelopeTransport,
    private val history: ChatHistory,
    private val sessions: SignalSessionManager,
    private val localAccountId: String,
    private val localDeviceId: Int,
    private val localDeviceUuid: String,
    private val localRoutingId: String,
    private val ownDevices: suspend () -> List<OwnDevice> = { emptyList() },
    private val isBlocked: (String) -> Boolean = { false },
    private val clock: () -> Long = { System.currentTimeMillis() },
    private val newId: () -> String = { UUID.randomUUID().toString() },
    private val remote: RemoteFederationTransport? = null,
    private val localAddress: String? = null,
) {
    init {
        require(localAccountId.isNotBlank()) { "local account id is required" }
        require(localDeviceId in 1..127) { "local device id must be 1..127" }
        require(localDeviceUuid.isNotBlank()) { "local device UUID is required" }
        require(localRoutingId.isNotBlank()) { "local routing id is required" }
    }

    private companion object {
        /** Server upload rate is 60/min per sender device; stay within one window. */
        const val MAX_ATTACHMENT_CHUNK_UPLOADS = 60
    }

    /**
     * Manual contact resolution: consumes a one-time prekey and returns the
     * account/device address needed for the Signal session. No phone/name/
     * contact list is involved.
     */
    suspend fun resolveContact(routingId: String): ChatPeer {
        val resolved = directory.resolvePreKeyBundle(routingId)
        return ChatPeer(
            accountId = resolved.accountId,
            deviceUuid = resolved.deviceUuid,
            signalDeviceId = resolved.bundle.deviceId,
            routingId = resolved.routingId,
            preKeyBundle = resolved.bundle,
            otherDevices = resolved.devices
                .filter { it.deviceUuid != resolved.deviceUuid }
                .map { device ->
                    ChatPeer(
                        accountId = resolved.accountId,
                        deviceUuid = device.deviceUuid,
                        signalDeviceId = device.signalDeviceId,
                        routingId = device.routingId,
                    )
                },
        )
    }

    /**
     * Resolves a remote contact by address through the home federation API.
     * All active devices are included; the first device becomes primary.
     */
    suspend fun resolveRemoteContact(address: String): ChatPeer {
        val transport = remote ?: error("remote federation is not configured")
        val resolved = transport.resolveRemotePreKeys(address)
        val devices = resolved.devices.map { device ->
            ChatPeer(
                accountId = resolved.address,
                deviceUuid = device.deviceUuid,
                signalDeviceId = device.bundle.deviceId,
                routingId = device.routingId,
                preKeyBundle = device.bundle,
                remoteAddress = resolved.address,
            )
        }
        val primary = devices.firstOrNull() ?: error("remote account has no active devices")
        return primary.copy(otherDevices = devices.drop(1))
    }

    /** Establishes the session on first send, encrypts, uploads and persists. */
    suspend fun sendMessage(peer: ChatPeer, body: String): String {
        require(body.isNotEmpty()) { "message body is empty" }
        val sentAt = clock()
        var primaryEnvelopeId: String? = null
        for (target in listOf(peer) + peer.otherDevices) {
            require(target.accountId == peer.accountId) { "fan-out account mismatch" }
            ensureSession(target)
            val envelopeId = uploadSignal(target, body, sentAt)
            if (primaryEnvelopeId == null) primaryEnvelopeId = envelopeId
        }
        val localId = primaryEnvelopeId ?: error("no recipient device")
        for (device in ownDevices().filter { it.deviceUuid != localDeviceUuid }) {
            require(device.signalDeviceId in 1..127) { "own device id is invalid" }
            val target = ChatPeer(
                accountId = localAccountId,
                deviceUuid = device.deviceUuid,
                signalDeviceId = device.signalDeviceId,
                routingId = device.routingId,
            )
            ensureSession(target)
            uploadSignal(
                target,
                SyncCodec.encode(SyncFrame(localId, peer, body, sentAt)),
                sentAt,
            )
        }
        history.insertMessage(
            id = localId,
            conversationId = peer.conversationKey,
            direction = "outgoing",
            body = body,
            sentAt = sentAt,
            receivedAt = sentAt,
            status = "sent",
        )
        return localId
    }

    /**
     * Sends a delivery/read receipt to the conversation peer and its active
     * devices. The local incoming message is marked with the same state.
     */
    suspend fun sendReceipt(peer: ChatPeer, messageId: String, state: String) {
        require(state == "delivered" || state == "read") { "invalid receipt state" }
        val receipt = ReceiptCodec.encode(ReceiptFrame(messageId, state))
        val sentAt = clock()
        for (target in (listOf(peer) + peer.otherDevices).distinctBy { it.deviceUuid }) {
            require(target.accountId == peer.accountId) { "receipt fan-out account mismatch" }
            ensureSession(target)
            uploadSignal(target, receipt, sentAt)
        }
        history.updateMessageStatus(messageId, state)
    }

    /**
     * Encrypts a file with AttachmentCipher and sends each 256 KiB chunk as a
     * Signal message. The transport cap is deliberately 4 MiB: the relay
     * currently allows 60 uploads/minute and 1 MiB envelopes, so a larger file
     * would be partially delivered. The plaintext never touches disk.
     */
    suspend fun sendAttachment(
        peer: ChatPeer,
        fileName: String?,
        mimeType: String?,
        plaintext: ByteArray,
    ): String {
        require(plaintext.isNotEmpty()) { "attachment is empty" }
        require(plaintext.size <= AttachmentCodec.MAX_TRANSPORT_BYTES) {
            "attachment exceeds transport limit"
        }
        val messageId = newId()
        val sentAt = clock()
        val recipientTargets = (listOf(peer) + peer.otherDevices)
            .distinctBy { it.deviceUuid }
            .map { it to null as ChatPeer? }
        val selfTargets = ownDevices()
            .filter { it.deviceUuid != localDeviceUuid }
            .map { device ->
                ChatPeer(
                    accountId = localAccountId,
                    deviceUuid = device.deviceUuid,
                    signalDeviceId = device.signalDeviceId,
                    routingId = device.routingId,
                ) to peer
            }
        val targets = recipientTargets + selfTargets
        // Each device has its own Signal session, file key and AAD owner.
        // Validate/encode every chunk before persisting anything.
        val copies = targets.map { (target, syncConversation) ->
            require(
                target.accountId == if (syncConversation == null) {
                    peer.accountId
                } else {
                    localAccountId
                },
            ) { "fan-out account mismatch" }
            ensureSession(target)
            val encrypted = AttachmentCipher.encrypt(
                plaintext = plaintext,
                ownerDevice = target.deviceUuid.toByteArray(StandardCharsets.UTF_8),
                fileName = fileName,
                mimeType = mimeType,
            )
            val manifest = encrypted.manifest
            val wireFrames = encrypted.chunks.map { chunk ->
                attachmentFrame(
                    messageId = messageId,
                    fileId = manifest.fileId,
                    fileName = manifest.fileName,
                    mimeType = manifest.mimeType,
                    sha256 = manifest.sha256,
                    plaintextSize = manifest.plaintextSize,
                    chunkCount = manifest.chunkCount,
                    recipientDevice = target.deviceUuid,
                    fileKey = manifest.key,
                    index = chunk.index,
                    ciphertext = chunk.data,
                    syncConversation = syncConversation,
                )
            }
            Triple(target, encrypted, wireFrames)
        }
        require(copies.sumOf { it.second.chunks.size } <= MAX_ATTACHMENT_CHUNK_UPLOADS) {
            "attachment fan-out exceeds relay upload limit"
        }
        val primary = copies.first().second
        val manifest = primary.manifest
        val expiresAt = RetentionPolicy.expiresAt(sentAt)
        history.insertMessage(
            id = messageId,
            conversationId = peer.conversationKey,
            direction = "outgoing",
            body = attachmentBody(manifest.fileName),
            sentAt = sentAt,
            receivedAt = sentAt,
            status = "sending",
        )
        history.insertAttachment(
            id = messageId,
            messageId = messageId,
            fileId = manifest.fileId,
            chunkCount = manifest.chunkCount,
            plaintextSize = manifest.plaintextSize,
            expiresAt = expiresAt,
            fileName = manifest.fileName,
            mimeType = manifest.mimeType,
            fileKey = manifest.key,
            ownerDevice = peer.deviceUuid,
            sha256 = manifest.sha256,
        )
        for ((target, encrypted, _) in copies) {
            val copyManifest = encrypted.manifest
            for (chunk in encrypted.chunks) {
                history.insertChunk(
                    fileId = copyManifest.fileId,
                    index = chunk.index,
                    ciphertext = chunk.data,
                    expiresAt = expiresAt,
                )
            }
            history.insertAttachmentCopy(
                LocalAttachmentCopy(
                    messageId = messageId,
                    targetAccountId = target.accountId,
                    deviceUuid = target.deviceUuid,
                    routingId = target.routingId,
                    signalDeviceId = target.signalDeviceId,
                    sync = target.accountId == localAccountId &&
                        target.deviceUuid != localDeviceUuid,
                    fileId = copyManifest.fileId,
                    chunkCount = copyManifest.chunkCount,
                    plaintextSize = copyManifest.plaintextSize,
                    fileName = copyManifest.fileName,
                    mimeType = copyManifest.mimeType,
                    fileKey = copyManifest.key,
                    sha256 = copyManifest.sha256,
                    expiresAt = expiresAt,
                    remoteAddress = target.remoteAddress,
                ),
            )
        }
        for ((target, _, wireFrames) in copies) {
            for (wire in wireFrames) {
                uploadSignal(target, wire, sentAt)
            }
        }
        history.updateMessageStatus(messageId, "sent")
        return messageId
    }

    /**
     * Re-sends all chunks of a locally persisted "sending" attachment. Chunk
     * inserts on the receiver are idempotent; this repairs a partial upload
     * without creating a second message.
     */
    suspend fun retryAttachment(peer: ChatPeer, messageId: String): String {
        val copies = history.attachmentCopies(messageId)
        if (copies.isEmpty()) {
            return retryPrimaryAttachment(peer, messageId)
        }
        require(copies.sumOf { it.chunkCount } <= MAX_ATTACHMENT_CHUNK_UPLOADS) {
            "attachment retry exceeds relay upload limit"
        }
        val sentAt = clock()
        for (copy in copies) {
            if (copy.sync) {
                require(copy.targetAccountId == localAccountId) {
                    "attachment sync owner mismatch"
                }
            } else {
                require(copy.targetAccountId == peer.accountId) {
                    "attachment fan-out account mismatch"
                }
            }
            val chunks = history.chunks(copy.fileId)
            if (chunks.size != copy.chunkCount) {
                throw AttachmentFormatException("attachment chunks missing")
            }
            val target = ChatPeer(
                accountId = copy.targetAccountId,
                deviceUuid = copy.deviceUuid,
                signalDeviceId = copy.signalDeviceId,
                routingId = copy.routingId,
                remoteAddress = copy.remoteAddress,
            )
            ensureSession(target)
            val frames = chunks.map { chunk ->
                attachmentFrame(
                    messageId = messageId,
                    fileId = copy.fileId,
                    fileName = copy.fileName,
                    mimeType = copy.mimeType,
                    sha256 = copy.sha256,
                    plaintextSize = copy.plaintextSize,
                    chunkCount = copy.chunkCount,
                    recipientDevice = copy.deviceUuid,
                    fileKey = copy.fileKey,
                    index = chunk.index,
                    ciphertext = chunk.ciphertext,
                    syncConversation = if (copy.sync) peer else null,
                )
            }
            for (wire in frames) {
                uploadSignal(target, wire, sentAt)
            }
        }
        history.updateMessageStatus(messageId, "sent")
        return messageId
    }

    private suspend fun retryPrimaryAttachment(peer: ChatPeer, messageId: String): String {
        val attachment = history.attachmentForMessage(messageId)
            ?: throw AttachmentFormatException("attachment not found")
        val fileKey = attachment.fileKey
            ?: throw AttachmentFormatException("attachment key missing")
        val sha256 = attachment.sha256
            ?: throw AttachmentFormatException("attachment digest missing")
        val ownerDevice = attachment.ownerDevice
            ?: throw AttachmentFormatException("attachment owner missing")
        if (ownerDevice != peer.deviceUuid) {
            throw AttachmentFormatException("attachment owner mismatch")
        }
        val chunks = history.chunks(attachment.fileId)
        if (chunks.size != attachment.chunkCount) {
            throw AttachmentFormatException("attachment chunks missing")
        }
        ensureSession(peer)
        val sentAt = clock()
        val frames = chunks.map { chunk ->
            attachmentFrame(
                messageId = messageId,
                fileId = attachment.fileId,
                fileName = attachment.fileName,
                mimeType = attachment.mimeType,
                sha256 = sha256,
                plaintextSize = attachment.plaintextSize,
                chunkCount = attachment.chunkCount,
                recipientDevice = ownerDevice,
                fileKey = fileKey,
                index = chunk.index,
                ciphertext = chunk.ciphertext,
            )
        }
        for (wire in frames) {
            uploadSignal(peer, wire, sentAt)
        }
        history.updateMessageStatus(messageId, "sent")
        return messageId
    }

    private fun attachmentFrame(
        messageId: String,
        fileId: ByteArray,
        fileName: String?,
        mimeType: String?,
        sha256: ByteArray,
        plaintextSize: Long,
        chunkCount: Int,
        recipientDevice: String,
        fileKey: ByteArray,
        index: Int,
        ciphertext: ByteArray,
        syncConversation: ChatPeer? = null,
    ): String = AttachmentCodec.encode(
        AttachmentChunkFrame(
            messageId = messageId,
            fileId = fileId,
            fileName = fileName,
            mimeType = mimeType,
            sha256 = sha256,
            plaintextSize = plaintextSize,
            chunkCount = chunkCount,
            chunkSize = AttachmentCipher.CHUNK_SIZE,
            recipientDevice = recipientDevice,
            fileKey = fileKey,
            index = index,
            ciphertext = ciphertext,
            syncConversation = syncConversation,
        ),
    )

    private suspend fun ensureSession(peer: ChatPeer) {
        require(peer.signalDeviceId in 1..127) { "peer device id must be 1..127" }
        val protocolAddress = SignalProtocolAddress(peer.signalAccountId, peer.signalDeviceId)
        if (sessions.store.containsSession(protocolAddress)) return
        val bundle = peer.preKeyBundle ?: if (peer.remoteAddress != null) {
            val transport = this.remote
                ?: error("remote federation is not configured")
            transport.resolveRemotePreKeys(peer.remoteAddress)
                .devices
                .firstOrNull { it.deviceUuid == peer.deviceUuid }
                ?.bundle
                ?: throw PeerBundleMismatchException("remote prekey bundle not found")
        } else {
            directory.getPreKeyBundle(peer.deviceUuid)
        }
        if (bundle.deviceId != peer.signalDeviceId) {
            throw PeerBundleMismatchException("bundle signal device id mismatch")
        }
        sessions.processServerPreKeyBundle(protocolAddress, bundle)
    }

    private suspend fun resolveSenderIdentity(
        frame: EnvelopeFrame,
        cache: MutableMap<String, DeviceIdentityView>,
    ): DeviceIdentityView {
        cache[frame.senderDeviceUuid]?.let { return it }
        val identity = try {
            directory.getDeviceIdentity(frame.senderDeviceUuid)
        } catch (error: Exception) {
            if (error is CancellationException) throw error
            val address = frame.senderAddress ?: throw error
            val transport = this.remote
                ?: throw error
            transport.getRemoteDeviceIdentity(address, frame.senderDeviceUuid)
        }
        cache[frame.senderDeviceUuid] = identity
        return identity
    }

    private suspend fun uploadSignal(
        peer: ChatPeer,
        plaintext: String,
        sentAt: Long,
    ): String {
        val protocolAddress = SignalProtocolAddress(peer.signalAccountId, peer.signalDeviceId)
        val encrypted = sessions.encrypt(
            protocolAddress,
            plaintext.toByteArray(StandardCharsets.UTF_8),
        )
        val envelopeId = newId()
        val senderAddress = if (peer.remoteAddress != null) {
            localAddress ?: error("local address is required for remote sends")
        } else {
            null
        }
        val frame = EnvelopeFrame(
            senderAccountId = localAccountId,
            senderDeviceUuid = localDeviceUuid,
            senderSignalDeviceId = localDeviceId,
            senderRoutingId = localRoutingId,
            sentAt = sentAt,
            ciphertextType = encrypted.type,
            ciphertext = encrypted.bytes,
            senderAddress = senderAddress,
        )
        val payload = EnvelopeCodec.encode(frame)
        if (peer.remoteAddress != null) {
            val transport = this.remote
                ?: error("remote federation is not configured")
            transport.sendRemoteEnvelope(
                address = peer.remoteAddress,
                envelopeId = envelopeId,
                recipientRoutingId = peer.routingId,
                ciphertext = payload,
            )
        } else {
            relay.uploadEnvelope(
                id = envelopeId,
                recipientRoutingId = peer.routingId,
                ciphertext = payload,
                ttlSeconds = RelayClient.MAX_TTL_SECONDS,
            )
        }
        return envelopeId
    }

    /**
     * Pulls, authenticates sender addresses against the directory, decrypts,
     * persists and acks. Failed envelopes are not acked and are reported so a
     * later pull can retry after directory/network recovery.
     */
    suspend fun receive(limit: Int = 50): ChatReceiveResult {
        val messages = ArrayList<ReceivedChatMessage>()
        val failures = ArrayList<ChatReceiveFailure>()
        val peers = ArrayList<ChatPeer>()
        val identityCache = HashMap<String, DeviceIdentityView>()
        for (envelope in relay.pullEnvelopes(limit)) {
            try {
                val frame = EnvelopeCodec.decode(envelope.ciphertext)
                val identity = resolveSenderIdentity(frame, identityCache)
                val peerSignalName = frame.senderAddress ?: identity.accountId
                val conversationId = frame.senderAddress ?: identity.accountId
                if (identity.accountId != frame.senderAccountId ||
                    identity.deviceUuid != frame.senderDeviceUuid ||
                    identity.signalDeviceId != frame.senderSignalDeviceId ||
                    identity.routingId != frame.senderRoutingId
                ) {
                    throw SenderIdentityMismatchException("sender header mismatch")
                }
                if (identity.accountId != localAccountId && isBlocked(conversationId)) {
                    // Local block: drop and ack without decrypting or persisting.
                    // The relay still saw the opaque envelope; it is not retained
                    // for an offline device after this ack.
                    relay.ackEnvelope(envelope.id)
                    continue
                }
                val remote = SignalProtocolAddress(
                    peerSignalName,
                    identity.signalDeviceId,
                )
                val plaintext = sessions.decrypt(
                    remote,
                    SignalCiphertext(frame.ciphertextType, frame.ciphertext),
                )
                val storedIdentity = sessions.store.getIdentity(remote)
                    ?: throw SenderIdentityMismatchException("no session identity")
                val storedKey = Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(storedIdentity.serialize())
                if (storedKey != identity.identityKey) {
                    throw SenderIdentityMismatchException("Signal identity mismatch")
                }
                val body = String(plaintext, StandardCharsets.UTF_8)
                val receivedAt = clock()
                if (identity.accountId == localAccountId &&
                    identity.deviceUuid != localDeviceUuid
                ) {
                    val sync = SyncCodec.decode(body)
                    if (sync != null) {
                        history.insertMessage(
                            id = sync.messageId,
                            conversationId = sync.conversation.accountId,
                            direction = "outgoing",
                            body = sync.body,
                            sentAt = sync.sentAt,
                            receivedAt = receivedAt,
                            status = "sent",
                        )
                        relay.ackEnvelope(envelope.id)
                        if (peers.none {
                                it.accountId == sync.conversation.accountId &&
                                    it.deviceUuid == sync.conversation.deviceUuid
                            }
                        ) {
                            peers += sync.conversation
                        }
                        continue
                    }
                }
                val receipt = ReceiptCodec.decode(body)
                if (receipt != null) {
                    val local = history.getMessage(receipt.messageId)
                    if (local != null &&
                        local.direction == "outgoing" &&
                        local.conversationId == conversationId
                    ) {
                        val next = when {
                            receipt.state == "read" -> "read"
                            local.status == "read" -> null
                            else -> "delivered"
                        }
                        if (next != null) {
                            history.updateMessageStatus(local.id, next)
                        }
                    }
                    relay.ackEnvelope(envelope.id)
                    continue
                }
                val attachment = AttachmentCodec.decode(body)
                val peer = ChatPeer(
                    accountId = conversationId,
                    deviceUuid = identity.deviceUuid,
                    signalDeviceId = identity.signalDeviceId,
                    routingId = identity.routingId,
                    remoteAddress = frame.senderAddress,
                )
                if (attachment != null) {
                    if (attachment.recipientDevice != localDeviceUuid) {
                        throw SenderIdentityMismatchException("attachment recipient mismatch")
                    }
                    val syncConversation = attachment.syncConversation
                    if (syncConversation != null) {
                        if (identity.accountId != localAccountId ||
                            identity.deviceUuid == localDeviceUuid
                        ) {
                            throw SenderIdentityMismatchException("attachment sync sender mismatch")
                        }
                        val expiresAt = RetentionPolicy.expiresAt(receivedAt)
                        history.insertMessage(
                            id = attachment.messageId,
                            conversationId = syncConversation.accountId,
                            direction = "outgoing",
                            body = attachmentBody(attachment.fileName),
                            sentAt = frame.sentAt,
                            receivedAt = receivedAt,
                            status = "sent",
                        )
                        history.insertAttachment(
                            id = attachment.messageId,
                            messageId = attachment.messageId,
                            fileId = attachment.fileId,
                            chunkCount = attachment.chunkCount,
                            plaintextSize = attachment.plaintextSize,
                            expiresAt = expiresAt,
                            fileName = attachment.fileName,
                            mimeType = attachment.mimeType,
                            fileKey = attachment.fileKey,
                            ownerDevice = localDeviceUuid,
                            sha256 = attachment.sha256,
                        )
                        history.insertChunk(
                            fileId = attachment.fileId,
                            index = attachment.index,
                            ciphertext = attachment.ciphertext,
                            expiresAt = expiresAt,
                        )
                        relay.ackEnvelope(envelope.id)
                        if (peers.none {
                                it.accountId == syncConversation.accountId &&
                                    it.deviceUuid == syncConversation.deviceUuid
                            }
                        ) {
                            peers += syncConversation
                        }
                        continue
                    }
                    val expiresAt = RetentionPolicy.expiresAt(receivedAt)
                    val inserted = history.insertMessage(
                        id = attachment.messageId,
                        conversationId = conversationId,
                        direction = "incoming",
                        body = attachmentBody(attachment.fileName),
                        sentAt = frame.sentAt,
                        receivedAt = receivedAt,
                        status = "received",
                    )
                    history.insertAttachment(
                        id = attachment.messageId,
                        messageId = attachment.messageId,
                        fileId = attachment.fileId,
                        chunkCount = attachment.chunkCount,
                        plaintextSize = attachment.plaintextSize,
                        expiresAt = expiresAt,
                        fileName = attachment.fileName,
                        mimeType = attachment.mimeType,
                        fileKey = attachment.fileKey,
                        ownerDevice = attachment.recipientDevice,
                        sha256 = attachment.sha256,
                    )
                    history.insertChunk(
                        fileId = attachment.fileId,
                        index = attachment.index,
                        ciphertext = attachment.ciphertext,
                        expiresAt = expiresAt,
                    )
                    val keyChanged = sessions.store.isKeyChangePending(remote)
                    relay.ackEnvelope(envelope.id)
                    if (inserted > 0) {
                        messages += ReceivedChatMessage(
                            id = attachment.messageId,
                            peer = peer,
                            body = attachmentBody(attachment.fileName),
                            sentAt = frame.sentAt,
                            receivedAt = receivedAt,
                            duplicate = false,
                            keyChanged = keyChanged,
                        )
                    }
                } else {
                    val inserted = history.insertMessage(
                        id = envelope.id,
                        conversationId = conversationId,
                        direction = "incoming",
                        body = body,
                        sentAt = frame.sentAt,
                        receivedAt = receivedAt,
                        status = "received",
                    )
                    val keyChanged = sessions.store.isKeyChangePending(remote)
                    relay.ackEnvelope(envelope.id)
                    messages += ReceivedChatMessage(
                        id = envelope.id,
                        peer = peer,
                        body = body,
                        sentAt = frame.sentAt,
                        receivedAt = receivedAt,
                        duplicate = inserted <= 0,
                        keyChanged = keyChanged,
                    )
                }
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                failures += ChatReceiveFailure(
                    envelopeId = envelope.id,
                    kind = error.javaClass.simpleName,
                )
            }
        }
        return ChatReceiveResult(messages = messages, failures = failures, peers = peers)
    }

    fun attachmentForMessage(messageId: String): LocalAttachment? =
        history.attachmentForMessage(messageId)

    fun attachmentChunks(fileId: ByteArray): List<LocalChunk> = history.chunks(fileId)

    /** Decrypts a locally stored attachment only when every chunk is present. */
    fun decryptAttachment(messageId: String): ByteArray? {
        val attachment = history.attachmentForMessage(messageId) ?: return null
        val key = attachment.fileKey ?: return null
        val sha256 = attachment.sha256 ?: return null
        val ownerDevice = attachment.ownerDevice ?: return null
        val chunks = history.chunks(attachment.fileId)
        if (chunks.size != attachment.chunkCount) return null
        val ownerBytes = ownerDevice.toByteArray(StandardCharsets.UTF_8)
        val manifest = AttachmentManifest(
            version = AttachmentCipher.VERSION,
            fileId = attachment.fileId,
            key = key,
            sha256 = sha256,
            plaintextSize = attachment.plaintextSize,
            chunkCount = attachment.chunkCount,
            chunkSize = AttachmentCipher.CHUNK_SIZE,
            recipientDevice = ownerBytes,
            fileName = attachment.fileName,
            mimeType = attachment.mimeType,
        )
        return try {
            AttachmentCipher.decrypt(
                manifest = manifest,
                chunks = chunks.map { EncryptedChunk(it.index, it.ciphertext) },
                ownerDevice = ownerBytes,
            )
        } catch (_: Exception) {
            null
        }
    }

    private fun attachmentBody(fileName: String?): String =
        "[Attachment] ${fileName ?: "file"}"

    /** Safety number for the current peer identity, or null before a session. */
    fun safetyNumber(peer: ChatPeer): SafetyNumber? {
        val remote = SignalProtocolAddress(peer.signalAccountId, peer.signalDeviceId)
        return try {
            sessions.safetyNumber(
                remote,
                if (peer.remoteAddress != null && localAddress != null) {
                    SignalProtocolAddress(localAddress, localDeviceId)
                } else {
                    null
                },
            )
        } catch (_: IllegalStateException) {
            null
        }
    }

    fun isIdentityVerified(peer: ChatPeer): Boolean {
        val remote = SignalProtocolAddress(peer.signalAccountId, peer.signalDeviceId)
        return sessions.store.isIdentityVerified(remote)
    }

    /** True when a received/processed message changed the remote identity key. */
    fun isKeyChangePending(peer: ChatPeer): Boolean {
        val remote = SignalProtocolAddress(peer.signalAccountId, peer.signalDeviceId)
        return sessions.store.isKeyChangePending(remote)
    }

    fun markIdentityVerified(peer: ChatPeer) {
        val remote = SignalProtocolAddress(peer.signalAccountId, peer.signalDeviceId)
        sessions.markVerified(remote)
    }

    fun loadMessages(conversationId: String): List<LocalMessage> =
        history.loadMessages(conversationId, clock())

    fun listConversations(): List<ConversationSummary> =
        history.listConversations(clock())

    /**
     * Uploads a fresh batch of one-time prekeys for the local device. The app
     * still needs a periodic/triggered replenishment policy.
     */
    suspend fun replenishPreKeys(oneTimeCount: Int = 20): Int {
        val upload = sessions.createPreKeyUpload(oneTimeCount)
        return directory.uploadPreKeys(
            deviceUuid = localDeviceUuid,
            signedPreKeys = listOf(upload.signedPreKey),
            kyberPreKeys = listOf(upload.kyberPreKey),
            oneTimePreKeys = upload.oneTimePreKeys,
        )
    }
}
