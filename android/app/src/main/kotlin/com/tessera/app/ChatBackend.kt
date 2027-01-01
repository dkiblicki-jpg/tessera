package com.tessera.app

import com.tessera.core.auth.OwnDevice
import com.tessera.core.auth.TesseraAuthClient
import com.tessera.core.chat.ChatPeer
import com.tessera.core.chat.ChatReceiveResult
import com.tessera.core.chat.ChatTransport
import com.tessera.core.contacts.LocalContact
import com.tessera.core.relay.RelayWakeClient
import com.tessera.core.retention.LocalAttachment
import com.tessera.core.retention.ConversationSummary
import com.tessera.core.retention.LocalMessage
import com.tessera.core.retention.PurgeResult
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * The narrow, UI-testable chat surface. ChatViewModel owns only view state;
 * every SQLCipher, libsignal, relay and wake operation goes through this
 * interface. The production implementation below is the only place that
 * touches TesseraCore for chat.
 */
interface ChatBackend {
    val ownRoutingId: String?
    suspend fun receive(): ChatReceiveResult
    fun contacts(): List<LocalContact>
    fun upsertContact(peer: ChatPeer, displayName: String?)
    fun renameContact(accountId: String, name: String)
    fun listConversations(): List<ConversationSummary>
    fun loadMessages(accountId: String): List<LocalMessage>
    fun deleteConversation(accountId: String): PurgeResult
    fun clearHistory(): PurgeResult
    fun deleteContact(accountId: String): Int
    fun isBlocked(accountId: String): Boolean
    fun blockContact(accountId: String)
    fun unblockContact(accountId: String)
    suspend fun resolveContact(routingId: String): ChatPeer
    suspend fun resolveRemoteContact(address: String): ChatPeer =
        error("remote contacts are not supported by this backend")
    suspend fun sendMessage(peer: ChatPeer, text: String)
    suspend fun sendAttachment(
        peer: ChatPeer,
        fileName: String?,
        mimeType: String?,
        plaintext: ByteArray,
    )

    suspend fun retryAttachment(peer: ChatPeer, messageId: String)
    suspend fun sendReceipt(peer: ChatPeer, messageId: String, state: String)
    fun attachmentForMessage(messageId: String): LocalAttachment?
    fun decryptAttachment(messageId: String): ByteArray?
    suspend fun maybeReplenishPreKeys()
    fun safetyNumber(peer: ChatPeer): String?
    fun safetyNumberScannable(peer: ChatPeer): ByteArray?
    fun isIdentityVerified(peer: ChatPeer): Boolean
    fun isKeyChangePending(peer: ChatPeer): Boolean
    fun markIdentityVerified(peer: ChatPeer)
    fun startWake(scope: CoroutineScope, onWake: () -> Unit)
    fun stop()
}

interface ChatBackendFactory {
    suspend fun create(): ChatBackend
}

class AndroidChatBackendFactory(
    private val authClient: TesseraAuthClient,
    private val config: AuthConfig,
    private val devices: DeviceProvisioner,
    private val preferences: SessionPreferences,
    private val operationMutex: Mutex = Mutex(),
) : ChatBackendFactory {
    override suspend fun create(): ChatBackend {
        val core = devices.currentCore() ?: error("Local device is not open")
        val accountId = preferences.accountId() ?: error("No active account")
        val deviceId = preferences.deviceId()
        if (core.localAccountId != accountId || core.localDeviceId != deviceId) {
            error("Local device does not match the active account")
        }
        var deviceUuid = preferences.deviceUuid()
        var routingId = preferences.routingId()
        if (deviceUuid.isNullOrBlank() || routingId.isNullOrBlank()) {
            val current = authClient.listDevices().firstOrNull { it.current }
                ?: error("Current device is missing from the server")
            deviceUuid = current.id
            routingId = current.routingId
            preferences.saveDeviceIdentity(deviceUuid, routingId)
        }
        val relay = core.newRelayClient(config.baseUrl, config.pins, authClient)
        val localAddress = runCatching { authClient.getOwnAddress().address }.getOrNull()
        val chat = core.newChatTransport(
            directory = authClient,
            relay = relay,
            localDeviceUuid = deviceUuid,
            localRoutingId = routingId,
            remote = authClient,
            localAddress = localAddress,
            ownDevices = {
                authClient.listDevices()
                    .filter { it.status == "active" && !it.current }
                    .map { OwnDevice(it.id, it.routingId, it.signalDeviceId) }
            },
        )
        val backend = AndroidChatBackend(
            core,
            chat,
            authClient,
            config,
            preferences,
            operationMutex,
        )
        backend.maybeReplenishPreKeys()
        return backend
    }
}

private class AndroidChatBackend(
    private val core: com.tessera.core.TesseraCore,
    private val chat: ChatTransport,
    private val authClient: TesseraAuthClient,
    private val config: AuthConfig,
    private val preferences: SessionPreferences,
    private val operationMutex: Mutex,
) : ChatBackend {
    override val ownRoutingId: String? get() = preferences.routingId()
    private var wakeClient: RelayWakeClient? = null

    override suspend fun receive(): ChatReceiveResult =
        operationMutex.withLock { chat.receive() }
    override fun contacts(): List<LocalContact> = core.contacts.list()
    override fun upsertContact(peer: ChatPeer, displayName: String?) =
        core.contacts.upsert(peer, displayName)

    override fun renameContact(accountId: String, name: String) =
        core.contacts.rename(accountId, name)

    override fun listConversations(): List<ConversationSummary> = chat.listConversations()
    override fun loadMessages(accountId: String): List<LocalMessage> = chat.loadMessages(accountId)
    override fun deleteConversation(accountId: String): PurgeResult =
        core.deleteConversation(accountId)
    override fun clearHistory(): PurgeResult = core.purgeAllHistory()
    override fun deleteContact(accountId: String): Int = core.contacts.delete(accountId)
    override fun isBlocked(accountId: String): Boolean = core.contacts.isBlocked(accountId)
    override fun blockContact(accountId: String) = core.contacts.block(accountId)
    override fun unblockContact(accountId: String) = core.contacts.unblock(accountId)
    override suspend fun resolveContact(routingId: String): ChatPeer =
        operationMutex.withLock { chat.resolveContact(routingId) }
    override suspend fun resolveRemoteContact(address: String): ChatPeer =
        operationMutex.withLock { chat.resolveRemoteContact(address) }
    override suspend fun sendMessage(peer: ChatPeer, text: String) {
        operationMutex.withLock { chat.sendMessage(peer, text) }
    }

    override suspend fun sendAttachment(
        peer: ChatPeer,
        fileName: String?,
        mimeType: String?,
        plaintext: ByteArray,
    ) {
        operationMutex.withLock { chat.sendAttachment(peer, fileName, mimeType, plaintext) }
    }

    override suspend fun retryAttachment(peer: ChatPeer, messageId: String) {
        operationMutex.withLock { chat.retryAttachment(peer, messageId) }
    }

    override suspend fun sendReceipt(peer: ChatPeer, messageId: String, state: String) {
        operationMutex.withLock { chat.sendReceipt(peer, messageId, state) }
    }

    override fun attachmentForMessage(messageId: String): LocalAttachment? =
        chat.attachmentForMessage(messageId)

    override fun decryptAttachment(messageId: String): ByteArray? =
        chat.decryptAttachment(messageId)

    override fun safetyNumber(peer: ChatPeer): String? = chat.safetyNumber(peer)?.displayText
    override fun safetyNumberScannable(peer: ChatPeer): ByteArray? =
        chat.safetyNumber(peer)?.scannable
    override fun isIdentityVerified(peer: ChatPeer): Boolean = chat.isIdentityVerified(peer)
    override fun isKeyChangePending(peer: ChatPeer): Boolean =
        chat.isKeyChangePending(peer)
    override fun markIdentityVerified(peer: ChatPeer) = chat.markIdentityVerified(peer)

    override suspend fun maybeReplenishPreKeys() {
        operationMutex.withLock {
            val now = System.currentTimeMillis()
            val lastRefresh = preferences.prekeyRefreshAt()
            if (lastRefresh == null || now - lastRefresh >= PREKEY_REFRESH_INTERVAL_MS) {
                runCatching { chat.replenishPreKeys(20) }
                    .onSuccess { preferences.savePrekeyRefreshAt(now) }
            }
        }
    }

    override fun startWake(scope: CoroutineScope, onWake: () -> Unit) {
        if (wakeClient != null) return
        val wake = core.newWakeClient(
            baseUrl = config.baseUrl,
            pins = config.pins,
            tokenProvider = authClient,
            onWake = onWake,
        )
        wake.start(scope)
        wakeClient = wake
    }

    override fun stop() {
        wakeClient?.stop()
        wakeClient = null
    }

    private companion object {
        const val PREKEY_REFRESH_INTERVAL_MS = 24L * 60L * 60L * 1000L
    }
}
