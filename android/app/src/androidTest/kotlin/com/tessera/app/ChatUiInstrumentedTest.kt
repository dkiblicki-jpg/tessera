package com.tessera.app

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SdkSuppress
import com.tessera.core.chat.ChatPeer
import com.tessera.core.chat.ChatReceiveResult
import com.tessera.core.contacts.LocalContact
import com.tessera.core.retention.ConversationSummary
import com.tessera.core.retention.LocalAttachment
import com.tessera.core.retention.LocalMessage
import com.tessera.core.retention.PurgeResult
import kotlinx.coroutines.CoroutineScope
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
@SdkSuppress(maxSdkVersion = 35)
class ChatUiInstrumentedTest {
    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun rendersConversationSafetyAttachmentAndComposer() {
        val backend = FakeChatBackend()
        val viewModel = ChatViewModel(
            backendFactory = object : ChatBackendFactory {
                override suspend fun create(): ChatBackend = backend
            },
        )
        val contact = LocalContact(
            accountId = "22222222-2222-4222-8222-222222222222",
            routingId = "BBBBBBBBBBBBBBBBBBBBBB",
            deviceUuid = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            signalDeviceId = 2,
            displayName = "Bob",
        )
        val message = LocalMessage(
            id = "11111111-1111-4111-8111-111111111111",
            conversationId = contact.accountId,
            direction = "incoming",
            body = "[Attachment] report.pdf",
            sentAt = 1_700_000_000_000,
            receivedAt = 1_700_000_000_000,
            expiresAt = Long.MAX_VALUE,
            notificationId = null,
            status = "received",
        )
        val attachment = LocalAttachment(
            id = message.id,
            messageId = message.id,
            fileId = ByteArray(16) { 1 },
            chunkCount = 2,
            plaintextSize = 300_000,
            fileName = "report.pdf",
            mimeType = "application/pdf",
            fileKey = ByteArray(32) { 2 },
            ownerDevice = contact.deviceUuid,
            sha256 = ByteArray(32) { 3 },
        )
        val state = ChatUiState(
            selected = contact,
            messages = listOf(message),
            attachments = mapOf(message.id to attachment),
            safetyNumber = "safety-number",
            identityVerified = false,
        )

        composeRule.setContent {
            TesseraTheme {
                ChatThreadScreen(viewModel, state)
            }
        }

        composeRule.onNodeWithText("Bob").assertIsDisplayed()
        composeRule.onNodeWithText("[Attachment] report.pdf").assertIsDisplayed()
        composeRule.onNodeWithText("Save").assertIsDisplayed()
        composeRule.onNodeWithText("Safety number").assertIsDisplayed()
        composeRule.onNodeWithText("safety-number").assertIsDisplayed()
        composeRule.onNodeWithText("Attach file (max 4 MB)").assertIsDisplayed()
        composeRule.onNodeWithText("Send").assertIsDisplayed()
    }
}

private class FakeChatBackend : ChatBackend {
    override val ownRoutingId: String = "AAAAAAAAAAAAAAAAAAAAAA"

    override suspend fun receive(): ChatReceiveResult =
        ChatReceiveResult(emptyList(), emptyList())

    override fun contacts(): List<LocalContact> = emptyList()
    override fun upsertContact(peer: ChatPeer, displayName: String?) = Unit
    override fun renameContact(accountId: String, name: String) = Unit
    override fun listConversations(): List<ConversationSummary> = emptyList()
    override fun loadMessages(accountId: String): List<LocalMessage> = emptyList()
    override fun deleteConversation(accountId: String): PurgeResult = PurgeResult()
    override fun clearHistory(): PurgeResult = PurgeResult()
    override fun deleteContact(accountId: String): Int = 0
    override fun isBlocked(accountId: String): Boolean = false
    override fun blockContact(accountId: String) = Unit
    override fun unblockContact(accountId: String) = Unit

    override suspend fun resolveContact(routingId: String): ChatPeer =
        error("unused")

    override suspend fun sendMessage(peer: ChatPeer, text: String) = Unit

    override suspend fun sendAttachment(
        peer: ChatPeer,
        fileName: String?,
        mimeType: String?,
        plaintext: ByteArray,
    ) = Unit

    override suspend fun retryAttachment(peer: ChatPeer, messageId: String) = Unit
    override suspend fun sendReceipt(peer: ChatPeer, messageId: String, state: String) = Unit
    override fun attachmentForMessage(messageId: String): LocalAttachment? = null
    override fun decryptAttachment(messageId: String): ByteArray? = null
    override suspend fun maybeReplenishPreKeys() = Unit
    override fun safetyNumber(peer: ChatPeer): String? = null
    override fun safetyNumberScannable(peer: ChatPeer): ByteArray? = null
    override fun isIdentityVerified(peer: ChatPeer): Boolean = false
    override fun isKeyChangePending(peer: ChatPeer): Boolean = false
    override fun markIdentityVerified(peer: ChatPeer) = Unit

    override fun startWake(scope: CoroutineScope, onWake: () -> Unit) = Unit
    override fun stop() = Unit
}
