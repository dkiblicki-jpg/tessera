package com.tessera.app

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.tessera.core.auth.AuthApiException
import com.tessera.core.chat.ChatPeer
import com.tessera.core.chat.ChatReceiveResult
import com.tessera.core.contacts.LocalContact
import com.tessera.core.retention.ConversationSummary
import com.tessera.core.retention.LocalAttachment
import com.tessera.core.retention.LocalMessage
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class ChatUiState(
    val ownRoutingId: String? = null,
    val contacts: List<LocalContact> = emptyList(),
    val conversations: List<ConversationSummary> = emptyList(),
    val selected: LocalContact? = null,
    val messages: List<LocalMessage> = emptyList(),
    val attachments: Map<String, LocalAttachment> = emptyMap(),
    val safetyNumber: String? = null,
    val safetyNumberScannable: ByteArray? = null,
    val identityVerified: Boolean = false,
    val identityKeyChanged: Boolean = false,
    val blocked: Boolean = false,
    val busy: Boolean = false,
    val error: String? = null,
    val notice: String? = null,
)

/**
 * Chat list/thread state. It never stores plaintext outside the SQLCipher
 * LocalHistory; UI state holds the currently displayed messages only.
 */
class ChatViewModel(
    private val backendFactory: ChatBackendFactory,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
) : ViewModel() {
    private var backend: ChatBackend? = null
    private val pendingPeers = HashMap<String, ChatPeer>()
    private val _state = kotlinx.coroutines.flow.MutableStateFlow(ChatUiState())
    val state: kotlinx.coroutines.flow.StateFlow<ChatUiState> = _state

    fun reset() {
        backend?.stop()
        backend = null
        pendingPeers.clear()
        _state.value = ChatUiState()
    }

    override fun onCleared() {
        backend?.stop()
        backend = null
        super.onCleared()
    }

    fun dismissError() {
        _state.value = _state.value.copy(error = null)
    }

    /** Pulls new envelopes, decrypts, persists and refreshes the chat list. */
    fun refresh() = runOperation {
        val chat = ensureBackend()
        chat.maybeReplenishPreKeys()
        val result = chat.receive()
        var keyChanges = 0
        result.messages.forEach { message ->
            if (message.keyChanged) keyChanges += 1
            val existing = chat.contacts().firstOrNull { it.accountId == message.peer.accountId }
            chat.upsertContact(message.peer, existing?.displayName)
        }
        result.peers.forEach { peer ->
            val existing = chat.contacts().firstOrNull { it.accountId == peer.accountId }
            chat.upsertContact(peer, existing?.displayName)
        }
        val contacts = chat.contacts()
        val conversations = chat.listConversations()
        val selected = _state.value.selected?.let { old ->
            contacts.firstOrNull { it.accountId == old.accountId } ?: old
        }
        sendDeliveryReceipts(chat, result, contacts)
        if (selected == null || !chat.isBlocked(selected.accountId)) {
            sendReadReceipts(chat, selected)
        }
        val messages = selected?.let { chat.loadMessages(it.accountId) }.orEmpty()
        val attachments = attachments(chat, messages)
        val safety = selected?.let { chat.safetyNumber(it.toPeer()) }
        val safetyScannable = selected?.let { chat.safetyNumberScannable(it.toPeer()) }
        val verified = selected?.let { chat.isIdentityVerified(it.toPeer()) } ?: false
        val keyChanged = selected?.let { chat.isKeyChangePending(it.toPeer()) } ?: false
        val failures = result.failures.size
        _state.value = _state.value.copy(
            ownRoutingId = chat.ownRoutingId,
            contacts = contacts,
            conversations = conversations,
            selected = selected,
            messages = messages,
            attachments = attachments,
            safetyNumber = safety,
            safetyNumberScannable = safetyScannable,
            identityVerified = verified,
            identityKeyChanged = keyChanged,
            blocked = selected?.let { chat.isBlocked(it.accountId) } ?: false,
            busy = false,
            error = null,
            notice = when {
                keyChanges > 0 -> "$keyChanges contact key(s) changed; verify safety numbers."
                failures > 0 -> "$failures envelope(s) could not be authenticated."
                result.messages.isNotEmpty() -> "Received ${result.messages.size} message(s)."
                else -> null
            },
        )
    }

    fun addContact(routingId: String, displayName: String) = runOperation {
        val chat = ensureBackend()
        val peer = chat.resolveContact(routingId.trim())
        pendingPeers[peer.accountId] = peer
        chat.upsertContact(peer, displayName)
        val contacts = chat.contacts()
        val selected = contacts.first { it.accountId == peer.accountId }
        val messages = chat.loadMessages(selected.accountId)
        _state.value = _state.value.copy(
            ownRoutingId = chat.ownRoutingId,
            contacts = contacts,
            conversations = chat.listConversations(),
            selected = selected,
            messages = messages,
            attachments = attachments(chat, messages),
            safetyNumber = null,
            safetyNumberScannable = null,
            identityVerified = false,
            identityKeyChanged = false,
            blocked = chat.isBlocked(selected.accountId),
            busy = false,
            error = null,
            notice = "Contact added.",
        )
    }

    fun addRemoteContact(address: String, displayName: String) = runOperation {
        val chat = ensureBackend()
        val peer = chat.resolveRemoteContact(address.trim())
        pendingPeers[peer.accountId] = peer
        chat.upsertContact(peer, displayName)
        val contacts = chat.contacts()
        val selected = contacts.first { it.accountId == peer.accountId }
        val messages = chat.loadMessages(selected.accountId)
        _state.value = _state.value.copy(
            ownRoutingId = chat.ownRoutingId,
            contacts = contacts,
            conversations = chat.listConversations(),
            selected = selected,
            messages = messages,
            attachments = attachments(chat, messages),
            safetyNumber = null,
            safetyNumberScannable = null,
            identityVerified = false,
            identityKeyChanged = false,
            blocked = chat.isBlocked(selected.accountId),
            busy = false,
            error = null,
            notice = "Remote contact added.",
        )
    }

    fun clearSelection() {
        _state.value = _state.value.copy(
            selected = null,
            messages = emptyList(),
            attachments = emptyMap(),
            safetyNumber = null,
            safetyNumberScannable = null,
            identityVerified = false,
            identityKeyChanged = false,
            blocked = false,
        )
    }

    fun clearHistory() = runOperation {
        val chat = ensureBackend()
        val result = chat.clearHistory()
        val contacts = chat.contacts()
        _state.value = _state.value.copy(
            contacts = contacts,
            conversations = emptyList(),
            selected = null,
            messages = emptyList(),
            attachments = emptyMap(),
            safetyNumber = null,
            safetyNumberScannable = null,
            identityVerified = false,
            identityKeyChanged = false,
            blocked = false,
            busy = false,
            error = null,
            notice = "Local chat history cleared (${result.deletedMessages} messages).",
        )
    }

    fun setBlocked(contact: LocalContact, blocked: Boolean) = runOperation {
        val chat = ensureBackend()
        if (blocked) {
            chat.blockContact(contact.accountId)
        } else {
            chat.unblockContact(contact.accountId)
        }
        val messages = chat.loadMessages(contact.accountId)
        _state.value = _state.value.copy(
            selected = contact,
            messages = messages,
            attachments = attachments(chat, messages),
            blocked = blocked,
            busy = false,
            error = null,
            notice = if (blocked) {
                "Contact blocked locally. New messages are discarded."
            } else {
                "Contact unblocked."
            },
        )
    }

    fun select(contact: LocalContact) = runOperation {
        val chat = ensureBackend()
        if (!chat.isBlocked(contact.accountId)) {
            sendReadReceipts(chat, contact)
        }
        val messages = chat.loadMessages(contact.accountId)
        _state.value = _state.value.copy(
            selected = contact,
            messages = messages,
            attachments = attachments(chat, messages),
            safetyNumber = chat.safetyNumber(contact.toPeer()),
            safetyNumberScannable = chat.safetyNumberScannable(contact.toPeer()),
            identityVerified = chat.isIdentityVerified(contact.toPeer()),
            identityKeyChanged = chat.isKeyChangePending(contact.toPeer()),
            blocked = chat.isBlocked(contact.accountId),
            busy = false,
            error = null,
            notice = null,
        )
    }

    fun sendMessage(text: String) = runOperation {
        val contact = _state.value.selected ?: error("Select a contact")
        if (_state.value.blocked) error("Contact is blocked locally")
        if (text.isEmpty()) error("Message is empty")
        val chat = ensureBackend()
        val peer = pendingPeers[contact.accountId] ?: contact.toPeer()
        chat.sendMessage(peer, text)
        pendingPeers.remove(contact.accountId)
        val messages = chat.loadMessages(contact.accountId)
        _state.value = _state.value.copy(
            messages = messages,
            attachments = attachments(chat, messages),
            conversations = chat.listConversations(),
            safetyNumber = chat.safetyNumber(contact.toPeer()),
            safetyNumberScannable = chat.safetyNumberScannable(contact.toPeer()),
            identityVerified = chat.isIdentityVerified(contact.toPeer()),
            identityKeyChanged = chat.isKeyChangePending(contact.toPeer()),
            busy = false,
            error = null,
            notice = "Sent.",
        )
    }

    fun sendAttachment(
        fileName: String?,
        mimeType: String?,
        plaintext: ByteArray,
    ) = runOperation {
        val contact = _state.value.selected ?: error("Select a contact")
        if (_state.value.blocked) error("Contact is blocked locally")
        if (plaintext.isEmpty()) error("Attachment is empty")
        val chat = ensureBackend()
        val peer = pendingPeers[contact.accountId] ?: contact.toPeer()
        chat.sendAttachment(peer, fileName, mimeType, plaintext)
        pendingPeers.remove(contact.accountId)
        val messages = chat.loadMessages(contact.accountId)
        _state.value = _state.value.copy(
            messages = messages,
            attachments = attachments(chat, messages),
            conversations = chat.listConversations(),
            safetyNumber = chat.safetyNumber(contact.toPeer()),
            safetyNumberScannable = chat.safetyNumberScannable(contact.toPeer()),
            identityVerified = chat.isIdentityVerified(contact.toPeer()),
            identityKeyChanged = chat.isKeyChangePending(contact.toPeer()),
            busy = false,
            error = null,
            notice = "Sent.",
        )
    }

    fun retryAttachment(messageId: String) = runOperation {
        val contact = _state.value.selected ?: error("Select a contact")
        val chat = ensureBackend()
        val peer = pendingPeers[contact.accountId] ?: contact.toPeer()
        chat.retryAttachment(peer, messageId)
        val messages = chat.loadMessages(contact.accountId)
        _state.value = _state.value.copy(
            messages = messages,
            attachments = attachments(chat, messages),
            conversations = chat.listConversations(),
            safetyNumber = chat.safetyNumber(contact.toPeer()),
            safetyNumberScannable = chat.safetyNumberScannable(contact.toPeer()),
            identityVerified = chat.isIdentityVerified(contact.toPeer()),
            identityKeyChanged = chat.isKeyChangePending(contact.toPeer()),
            busy = false,
            error = null,
            notice = "Sent.",
        )
    }

    suspend fun decryptAttachment(messageId: String): ByteArray? {
        val chat = ensureBackend()
        val bytes = chat.decryptAttachment(messageId)
        if (bytes == null) {
            _state.value = _state.value.copy(
                error = "Attachment is incomplete, expired or failed authentication.",
            )
        }
        return bytes
    }

    private fun attachments(
        chat: ChatBackend,
        messages: List<LocalMessage>,
    ): Map<String, LocalAttachment> = messages.mapNotNull { message ->
        chat.attachmentForMessage(message.id)?.let { message.id to it }
    }.toMap()

    fun markIdentityVerified() = runOperation {
        val contact = _state.value.selected ?: error("Select a contact")
        val chat = ensureBackend()
        chat.markIdentityVerified(contact.toPeer())
        _state.value = _state.value.copy(
            identityVerified = true,
            identityKeyChanged = false,
            busy = false,
            error = null,
            notice = "Safety number marked verified.",
        )
    }

    fun deleteConversation(contact: LocalContact) = runOperation {
        val chat = ensureBackend()
        val result = chat.deleteConversation(contact.accountId)
        val conversations = chat.listConversations()
        val contacts = chat.contacts()
        _state.value = _state.value.copy(
            contacts = contacts,
            conversations = conversations,
            selected = null,
            messages = emptyList(),
            attachments = emptyMap(),
            safetyNumber = null,
            safetyNumberScannable = null,
            identityVerified = false,
            identityKeyChanged = false,
            notice = "Local chat deleted (${result.deletedMessages} messages).",
        )
    }

    fun removeContact(contact: LocalContact) = runOperation {
        val chat = ensureBackend()
        val conversationResult = chat.deleteConversation(contact.accountId)
        chat.deleteContact(contact.accountId)
        val contacts = chat.contacts()
        val conversations = chat.listConversations()
        _state.value = _state.value.copy(
            contacts = contacts,
            conversations = conversations,
            selected = null,
            messages = emptyList(),
            attachments = emptyMap(),
            safetyNumber = null,
            safetyNumberScannable = null,
            identityVerified = false,
            identityKeyChanged = false,
            notice = "Contact and local chat removed (${conversationResult.deletedMessages} messages).",
        )
    }

    fun rename(contact: LocalContact, name: String) = runOperation {
        val chat = ensureBackend()
        chat.renameContact(contact.accountId, name)
        val contacts = chat.contacts()
        val selected = contacts.firstOrNull { it.accountId == contact.accountId }
        _state.value = _state.value.copy(
            contacts = contacts,
            selected = selected,
            busy = false,
            error = null,
        )
    }

    private suspend fun sendDeliveryReceipts(
        chat: ChatBackend,
        result: ChatReceiveResult,
        contacts: List<LocalContact>,
    ) {
        for (message in result.messages.filter { !it.duplicate }) {
            val contact = contacts.firstOrNull { it.accountId == message.peer.accountId } ?: continue
            try {
                chat.sendReceipt(contact.toPeer(), message.id, "delivered")
            } catch (_: Exception) {
                // Best-effort; the next refresh/poll will retry.
            }
        }
    }

    private suspend fun sendReadReceipts(chat: ChatBackend, contact: LocalContact?) {
        if (contact == null) return
        val incoming = chat.loadMessages(contact.accountId)
            .filter { it.direction == "incoming" && it.status != "read" }
        for (message in incoming) {
            try {
                chat.sendReceipt(contact.toPeer(), message.id, "read")
            } catch (_: Exception) {
                // Best-effort; the next refresh/poll will retry.
            }
        }
    }

    private fun runOperation(block: suspend () -> Unit) {
        if (_state.value.busy) return
        viewModelScope.launch {
            _state.value = _state.value.copy(busy = true, error = null, notice = null)
            try {
                withContext(ioDispatcher) { block() }
                _state.value = _state.value.copy(busy = false)
            } catch (error: Exception) {
                _state.value = _state.value.copy(
                    busy = false,
                    error = mapError(error),
                )
            }
        }
    }

    private suspend fun ensureBackend(): ChatBackend {
        backend?.let { return it }
        val created = backendFactory.create()
        backend = created
        created.startWake(viewModelScope) { refresh() }
        return created
    }

    private fun mapError(error: Throwable): String = when (error) {
        is AuthApiException -> when (error.code) {
            401 -> "The session is no longer valid. Sign in again."
            403 -> "This device is not approved for chat."
            404 -> "Contact or device was not found."
            429 -> "Too many requests; retry shortly."
            else -> "Chat request failed (${error.code})."
        }
        else -> error.message?.take(160) ?: "Chat operation failed."
    }
}
