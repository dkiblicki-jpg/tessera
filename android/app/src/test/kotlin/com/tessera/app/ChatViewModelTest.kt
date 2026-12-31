package com.tessera.app

import com.tessera.core.auth.AuthApiException
import com.tessera.core.chat.ChatPeer
import com.tessera.core.chat.ChatReceiveResult
import com.tessera.core.chat.ReceivedChatMessage
import com.tessera.core.contacts.LocalContact
import com.tessera.core.retention.ConversationSummary
import com.tessera.core.retention.LocalAttachment
import com.tessera.core.retention.LocalMessage
import com.tessera.core.retention.PurgeResult
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class ChatViewModelTest {
    private val dispatcher = StandardTestDispatcher()

    @Before
    fun setUp() {
        Dispatchers.setMain(dispatcher)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    @Test
    fun refreshShowsTheSelectedThreadAndKeyChangeNotice() = runTest(dispatcher.scheduler) {
        val backend = FakeChatBackend()
        val contact = contact("account-1", "Alice")
        backend.contacts = listOf(contact)
        backend.safety = "safety-1"
        backend.messages["account-1"] = listOf(message("m1", "account-1", "hello"))
        val viewModel = viewModel(backend)

        viewModel.select(contact)
        advanceUntilIdle()
        backend.receiveResult = ChatReceiveResult(
            messages = listOf(
                ReceivedChatMessage(
                    id = "m1",
                    peer = contact.toPeer(),
                    body = "hello",
                    sentAt = 1,
                    receivedAt = 2,
                    duplicate = false,
                    keyChanged = true,
                ),
            ),
            failures = emptyList(),
        )
        viewModel.refresh()
        advanceUntilIdle()

        val state = viewModel.state.value
        assertEquals("account-1", state.selected?.accountId)
        assertEquals(listOf("m1"), state.messages.map { it.id })
        assertEquals("safety-1", state.safetyNumber)
        assertEquals("1 contact key(s) changed; verify safety numbers.", state.notice)
        assertEquals(1, backend.replenished)
        assertTrue(backend.receipts.contains("m1" to "delivered"))
        assertTrue(backend.receipts.contains("m1" to "read"))
        assertTrue(backend.wakeStarted)
    }

    @Test
    fun selectedPeerShowsKeyChangeAndMarkVerifiedClearsIt() = runTest(dispatcher.scheduler) {
        val backend = FakeChatBackend().apply {
            safety = "safety-1"
            identityKeyChanged = true
        }
        val contact = contact("account-1", "Alice")
        backend.contacts = listOf(contact)
        val viewModel = viewModel(backend)

        viewModel.select(contact)
        advanceUntilIdle()
        assertTrue(viewModel.state.value.identityKeyChanged)

        viewModel.markIdentityVerified()
        advanceUntilIdle()
        assertTrue(viewModel.state.value.identityVerified)
        assertFalse(viewModel.state.value.identityKeyChanged)
    }

    @Test
    fun syncedPeerIsAddedToContactsWithoutIncomingNotice() = runTest(dispatcher.scheduler) {
        val backend = FakeChatBackend()
        val peer = ChatPeer("account-sync", "device-sync", 3, "routing-sync")
        backend.receiveResult = ChatReceiveResult(
            messages = emptyList(),
            failures = emptyList(),
            peers = listOf(peer),
        )
        val viewModel = viewModel(backend)

        viewModel.refresh()
        advanceUntilIdle()

        assertEquals(listOf("account-sync"), viewModel.state.value.contacts.map { it.accountId })
        assertEquals(null, viewModel.state.value.notice)
        assertTrue(backend.wakeStarted)
    }

    @Test
    fun addContactResolvesAndSelectsThePeer() = runTest(dispatcher.scheduler) {
        val backend = FakeChatBackend().apply {
            resolvedPeer = ChatPeer("account-2", "device-2", 2, "routing-2")
        }
        val viewModel = viewModel(backend)

        viewModel.addContact(" routing-2 ", "Bob")
        advanceUntilIdle()

        assertEquals("routing-2", backend.resolvedRouting)
        assertEquals("account-2", viewModel.state.value.selected?.accountId)
        assertEquals("Bob", viewModel.state.value.selected?.displayName)
        assertEquals("Contact added.", viewModel.state.value.notice)
    }

    @Test
    fun sendMessageUsesTheResolvedPeerAndClearsPendingPeer() = runTest(dispatcher.scheduler) {
        val backend = FakeChatBackend().apply {
            resolvedPeer = ChatPeer("account-2", "device-2", 2, "routing-2")
        }
        val viewModel = viewModel(backend)
        viewModel.addContact("routing-2", "Bob")
        advanceUntilIdle()

        viewModel.sendMessage("first")
        advanceUntilIdle()
        viewModel.sendMessage("second")
        advanceUntilIdle()

        assertEquals(2, backend.sent.size)
        assertEquals("first", backend.sent[0].second)
        assertEquals("second", backend.sent[1].second)
        assertEquals("account-2", backend.sent[0].first.accountId)
        assertEquals("Sent.", viewModel.state.value.notice)
    }

    @Test
    fun sendAttachmentUsesTheSelectedPeer() = runTest(dispatcher.scheduler) {
        val backend = FakeChatBackend().apply {
            resolvedPeer = ChatPeer("account-2", "device-2", 2, "routing-2")
        }
        val viewModel = viewModel(backend)
        viewModel.addContact("routing-2", "Bob")
        advanceUntilIdle()

        viewModel.sendAttachment("file.bin", "application/octet-stream", ByteArray(32))
        advanceUntilIdle()

        assertEquals(1, backend.attachmentsSent.size)
        assertEquals("file.bin", backend.attachmentsSent.single().first)
        assertEquals(32, backend.attachmentsSent.single().third)
        assertEquals("Sent.", viewModel.state.value.notice)
    }

    @Test
    fun retryAttachmentUsesTheSelectedPeer() = runTest(dispatcher.scheduler) {
        val backend = FakeChatBackend().apply {
            resolvedPeer = ChatPeer("account-2", "device-2", 2, "routing-2")
        }
        val viewModel = viewModel(backend)
        viewModel.addContact("routing-2", "Bob")
        advanceUntilIdle()

        viewModel.retryAttachment("message-1")
        advanceUntilIdle()

        assertEquals(1, backend.retried)
        assertEquals("Sent.", viewModel.state.value.notice)
    }

    @Test
    fun markVerifiedAndRenameUpdateTheSelectedContact() = runTest(dispatcher.scheduler) {
        val backend = FakeChatBackend()
        val contact = contact("account-1", "Alice")
        backend.contacts = listOf(contact)
        val viewModel = viewModel(backend)
        viewModel.select(contact)
        advanceUntilIdle()

        viewModel.markIdentityVerified()
        advanceUntilIdle()
        assertTrue(viewModel.state.value.identityVerified)
        viewModel.rename(contact, "Alice B.")
        advanceUntilIdle()
        assertEquals("Alice B.", viewModel.state.value.selected?.displayName)
    }

    @Test
    fun deleteConversationClearsSelectedChatAndKeepsContact() = runTest(dispatcher.scheduler) {
        val backend = FakeChatBackend()
        val contact = contact("account-1", "Alice")
        backend.contacts = listOf(contact)
        backend.conversations = listOf(
            ConversationSummary(
                conversationId = contact.accountId,
                lastBody = "hello",
                lastSentAt = 1_700_000_000_000,
                lastDirection = "incoming",
            ),
        )
        backend.messages[contact.accountId] = listOf(
            message("msg-1", contact.accountId, "hello"),
        )
        val viewModel = viewModel(backend)
        viewModel.select(contact)
        advanceUntilIdle()
        assertTrue(viewModel.state.value.messages.isNotEmpty())

        viewModel.deleteConversation(contact)
        advanceUntilIdle()

        assertEquals(listOf(contact.accountId), backend.deletedConversations)
        assertNull(viewModel.state.value.selected)
        assertTrue(viewModel.state.value.messages.isEmpty())
        assertTrue(viewModel.state.value.conversations.isEmpty())
        assertEquals(listOf(contact), viewModel.state.value.contacts)
        assertEquals("Local chat deleted (1 messages).", viewModel.state.value.notice)
    }

    @Test
    fun removeContactDeletesLocalChatAndContact() = runTest(dispatcher.scheduler) {
        val backend = FakeChatBackend()
        val contact = contact("account-1", "Alice")
        backend.contacts = listOf(contact)
        backend.messages[contact.accountId] = listOf(
            message("msg-1", contact.accountId, "hello"),
        )
        val viewModel = viewModel(backend)
        viewModel.select(contact)
        advanceUntilIdle()

        viewModel.removeContact(contact)
        advanceUntilIdle()

        assertEquals(listOf(contact.accountId), backend.deletedConversations)
        assertEquals(listOf(contact.accountId), backend.deletedContacts)
        assertNull(viewModel.state.value.selected)
        assertTrue(viewModel.state.value.contacts.isEmpty())
        assertTrue(viewModel.state.value.conversations.isEmpty())
        assertTrue(viewModel.state.value.messages.isEmpty())
        assertEquals("Contact and local chat removed (1 messages).", viewModel.state.value.notice)
    }

    @Test
    fun blockContactPersistsAndDisablesSending() = runTest(dispatcher.scheduler) {
        val backend = FakeChatBackend()
        val contact = contact("account-1", "Alice")
        backend.contacts = listOf(contact)
        val viewModel = viewModel(backend)
        viewModel.select(contact)
        advanceUntilIdle()

        viewModel.setBlocked(contact, true)
        advanceUntilIdle()
        assertTrue(viewModel.state.value.blocked)
        assertTrue(backend.isBlocked(contact.accountId))
        assertTrue(viewModel.state.value.notice.orEmpty().contains("blocked"))

        viewModel.sendMessage("hello")
        advanceUntilIdle()
        assertTrue(backend.sent.isEmpty())
        assertTrue(viewModel.state.value.error.orEmpty().contains("blocked", ignoreCase = true))

        viewModel.setBlocked(contact, false)
        advanceUntilIdle()
        assertFalse(viewModel.state.value.blocked)
        assertFalse(backend.isBlocked(contact.accountId))
    }

    @Test
    fun clearHistoryRemovesMessagesAndConversationsButKeepsContacts() = runTest(dispatcher.scheduler) {
        val backend = FakeChatBackend()
        val contact = contact("account-1", "Alice")
        backend.contacts = listOf(contact)
        backend.conversations = listOf(
            ConversationSummary(
                conversationId = contact.accountId,
                lastBody = "hello",
                lastSentAt = 1_700_000_000_000,
                lastDirection = "incoming",
            ),
        )
        backend.messages[contact.accountId] = listOf(
            message("msg-1", contact.accountId, "hello"),
        )
        val viewModel = viewModel(backend)
        viewModel.select(contact)
        advanceUntilIdle()

        viewModel.clearHistory()
        advanceUntilIdle()

        assertNull(viewModel.state.value.selected)
        assertTrue(viewModel.state.value.messages.isEmpty())
        assertTrue(viewModel.state.value.conversations.isEmpty())
        assertEquals(listOf(contact), viewModel.state.value.contacts)
        assertEquals("Local chat history cleared (1 messages).", viewModel.state.value.notice)
    }

    @Test
    fun authErrorsAreMappedToStableUiMessages() = runTest(dispatcher.scheduler) {
        val backend = FakeChatBackend().apply {
            receiveError = AuthApiException(401, "invalid_token")
        }
        val viewModel = viewModel(backend)

        viewModel.refresh()
        advanceUntilIdle()

        assertEquals("The session is no longer valid. Sign in again.", viewModel.state.value.error)
        assertFalse(viewModel.state.value.busy)
    }

    @Test
    fun clearSelectionAndResetDropTheBackend() = runTest(dispatcher.scheduler) {
        val backend = FakeChatBackend()
        val contact = contact("account-1", "Alice")
        backend.contacts = listOf(contact)
        val viewModel = viewModel(backend)
        viewModel.select(contact)
        advanceUntilIdle()

        viewModel.clearSelection()
        assertNull(viewModel.state.value.selected)
        viewModel.reset()
        assertTrue(backend.stopped)
        assertEquals(ChatUiState(), viewModel.state.value)
    }

    private fun viewModel(backend: FakeChatBackend): ChatViewModel =
        ChatViewModel(
            backendFactory = object : ChatBackendFactory {
                override suspend fun create(): ChatBackend = backend
            },
            ioDispatcher = dispatcher,
        )

    private fun contact(accountId: String, name: String) = LocalContact(
        accountId = accountId,
        routingId = "routing-$accountId",
        deviceUuid = "device-$accountId",
        signalDeviceId = 1,
        displayName = name,
    )

    private fun message(id: String, accountId: String, body: String) = LocalMessage(
        id = id,
        conversationId = accountId,
        direction = "incoming",
        body = body,
        sentAt = 1,
        receivedAt = 2,
        expiresAt = Long.MAX_VALUE,
        notificationId = null,
        status = "received",
    )
}

private class FakeChatBackend : ChatBackend {
    override val ownRoutingId: String = "AAAAAAAAAAAAAAAAAAAAAA"
    var contacts: List<LocalContact> = emptyList()
    var messages: MutableMap<String, List<LocalMessage>> = mutableMapOf()
    var conversations: List<ConversationSummary> = emptyList()
    var resolvedPeer: ChatPeer? = null
    var resolvedRouting: String? = null
    var receiveResult = ChatReceiveResult(emptyList(), emptyList())
    var receiveError: Throwable? = null
    var safety: String? = null
    var verified = false
    var identityKeyChanged = false
    var wakeStarted = false
    var stopped = false
    var replenished = 0
    val sent = mutableListOf<Pair<ChatPeer, String>>()
    val attachmentsSent = mutableListOf<Triple<String?, String?, Int>>()
    val receipts = mutableListOf<Pair<String, String>>()
    var retried = 0
    val deletedConversations = mutableListOf<String>()
    val deletedContacts = mutableListOf<String>()

    override suspend fun receive(): ChatReceiveResult {
        receiveError?.let { throw it }
        return receiveResult
    }

    override fun contacts(): List<LocalContact> = contacts

    override fun upsertContact(peer: ChatPeer, displayName: String?) {
        val previous = contacts.firstOrNull { it.accountId == peer.accountId }
        val updated = LocalContact(
            accountId = peer.accountId,
            routingId = peer.routingId,
            deviceUuid = peer.deviceUuid,
            signalDeviceId = peer.signalDeviceId,
            displayName = displayName ?: previous?.displayName,
            otherDevices = peer.otherDevices,
        )
        contacts = contacts.filterNot { it.accountId == peer.accountId } + updated
    }

    override fun renameContact(accountId: String, name: String) {
        contacts = contacts.map {
            if (it.accountId == accountId) it.copy(displayName = name) else it
        }
    }

    override fun listConversations(): List<ConversationSummary> = conversations
    override fun loadMessages(accountId: String): List<LocalMessage> = messages[accountId].orEmpty()

    override fun deleteConversation(accountId: String): PurgeResult {
        deletedConversations += accountId
        val removed = messages.remove(accountId).orEmpty().size
        conversations = conversations.filterNot { it.conversationId == accountId }
        return PurgeResult(deletedMessages = removed)
    }

    override fun clearHistory(): PurgeResult {
        val removed = messages.values.sumOf { it.size }
        messages.clear()
        conversations = emptyList()
        return PurgeResult(deletedMessages = removed)
    }

    override fun deleteContact(accountId: String): Int {
        val before = contacts.size
        contacts = contacts.filterNot { it.accountId == accountId }
        deletedContacts += accountId
        return before - contacts.size
    }

    val blockedAccounts = mutableSetOf<String>()
    override fun isBlocked(accountId: String): Boolean = accountId in blockedAccounts
    override fun blockContact(accountId: String) {
        blockedAccounts += accountId
    }

    override fun unblockContact(accountId: String) {
        blockedAccounts -= accountId
    }

    override suspend fun resolveContact(routingId: String): ChatPeer {
        resolvedRouting = routingId
        return resolvedPeer ?: error("no peer")
    }

    override suspend fun sendMessage(peer: ChatPeer, text: String) {
        sent += peer to text
    }

    override suspend fun sendAttachment(
        peer: ChatPeer,
        fileName: String?,
        mimeType: String?,
        plaintext: ByteArray,
    ) {
        attachmentsSent += Triple(fileName, mimeType, plaintext.size)
    }

    override suspend fun retryAttachment(peer: ChatPeer, messageId: String) {
        retried += 1
    }

    override suspend fun sendReceipt(peer: ChatPeer, messageId: String, state: String) {
        receipts += messageId to state
    }

    override fun attachmentForMessage(messageId: String): LocalAttachment? = null
    override fun decryptAttachment(messageId: String): ByteArray? = null

    override suspend fun maybeReplenishPreKeys() {
        replenished += 1
    }

    override fun safetyNumber(peer: ChatPeer): String? = safety
    override fun safetyNumberScannable(peer: ChatPeer): ByteArray? = null
    override fun isIdentityVerified(peer: ChatPeer): Boolean = verified
    override fun isKeyChangePending(peer: ChatPeer): Boolean = identityKeyChanged

    override fun markIdentityVerified(peer: ChatPeer) {
        verified = true
    }

    override fun startWake(scope: CoroutineScope, onWake: () -> Unit) {
        wakeStarted = true
    }

    override fun stop() {
        stopped = true
    }
}
