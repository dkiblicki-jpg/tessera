package com.tessera.app

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.widget.Toast
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.systemBars
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import com.tessera.core.chat.AttachmentCodec
import com.tessera.core.contacts.LocalContact
import com.tessera.core.retention.LocalAttachment
import com.tessera.core.retention.LocalMessage
import java.io.ByteArrayOutputStream
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun ChatListContent(chatViewModel: ChatViewModel, state: ChatUiState) {
    var addOpen by rememberSaveable { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        chatViewModel.refresh()
        while (isActive) {
            delay(20_000)
            chatViewModel.refresh()
        }
    }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (state.busy) LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
        state.error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        state.notice?.let { Text(it) }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { chatViewModel.refresh() }, enabled = !state.busy) {
                Text("Refresh")
            }
            Button(onClick = { addOpen = true }, enabled = !state.busy) {
                Text("Add contact")
            }
        }
        if (state.contacts.isEmpty()) {
            Text("Add a contact by its 22-character routing id.")
        }
        state.contacts.forEach { contact ->
            val summary = state.conversations.firstOrNull {
                it.conversationId == contact.accountId
            }
            Card(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable(enabled = !state.busy) {
                        chatViewModel.select(contact)
                    },
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        contactLabel(contact),
                        style = MaterialTheme.typography.titleMedium,
                    )
                    if (summary == null) {
                        Text("No messages yet", style = MaterialTheme.typography.bodySmall)
                    } else {
                        Text(
                            summary.lastBody,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            style = MaterialTheme.typography.bodyMedium,
                        )
                        Text(
                            formatTime(summary.lastSentAt),
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
            }
        }
    }
    if (addOpen) {
        AddContactDialog(
            ownRoutingId = state.ownRoutingId,
            onDismiss = { addOpen = false },
            onAdd = { routingId, remoteAddress, name ->
                addOpen = false
                if (remoteAddress.isNotBlank()) {
                    chatViewModel.addRemoteContact(remoteAddress, name)
                } else {
                    chatViewModel.addContact(routingId, name)
                }
            },
        )
    }
}

@Composable
private fun AddContactDialog(
    ownRoutingId: String?,
    onDismiss: () -> Unit,
    onAdd: (String, String, String) -> Unit,
) {
    var routingId by rememberSaveable { mutableStateOf("") }
    var remoteAddress by rememberSaveable { mutableStateOf("") }
    var name by rememberSaveable { mutableStateOf("") }
    val scanner = rememberLauncherForActivityResult(ScanContract()) { result ->
        result.contents?.let { raw ->
            ContactQR.parse(raw)?.let {
                routingId = it.take(22)
                remoteAddress = ""
            }
        }
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Add contact") },
        text = {
            Column(
                verticalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.verticalScroll(rememberScrollState()),
            ) {
                Text("Ask the other person for their routing id/QR, or enter a remote address (localpart@organization-domain).")
                OutlinedTextField(
                    value = routingId,
                    onValueChange = { routingId = it.trim().take(22) },
                    label = { Text("Routing id (22 characters)") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Ascii),
                )
                OutlinedTextField(
                    value = remoteAddress,
                    onValueChange = { remoteAddress = it.trim().lowercase().take(320) },
                    label = { Text("Remote address (optional)") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(
                        onClick = {
                            scanner.launch(
                                ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                            )
                        },
                    ) {
                        Text("Scan QR")
                    }
                }
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it.take(64) },
                    label = { Text("Local name (optional)") },
                    singleLine = true,
                )
                if (ownRoutingId != null) {
                    Text("My contact QR", style = MaterialTheme.typography.titleSmall)
                    QrCode(
                        uri = ContactQR.payload(ownRoutingId),
                        contentDescription = "My contact QR code",
                    )
                    Text(
                        ownRoutingId,
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                    )
                    Text(
                        "Contains only your opaque routing id.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = { onAdd(routingId, remoteAddress, name) },
                enabled = routingId.length == 22 || remoteAddress.isNotBlank(),
            ) { Text("Add") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

@Composable
fun ChatThreadScreen(chatViewModel: ChatViewModel, state: ChatUiState) {
    val contact = state.selected ?: return
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var draft by rememberSaveable(contact.accountId) { mutableStateOf("") }
    var attachmentError by rememberSaveable(contact.accountId) { mutableStateOf<String?>(null) }
    var renaming by rememberSaveable(contact.accountId) { mutableStateOf(false) }
    var deleting by rememberSaveable(contact.accountId) { mutableStateOf(false) }
    var removingContact by rememberSaveable(contact.accountId) { mutableStateOf(false) }
    var renameText by rememberSaveable(contact.accountId) {
        mutableStateOf(contact.displayName.orEmpty())
    }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            scope.launch {
                val file = withContext(Dispatchers.IO) { readAttachment(context, uri) }
                if (file == null) {
                    attachmentError = "Attachment is too large (max 4 MB) or unreadable."
                } else {
                    attachmentError = null
                    chatViewModel.sendAttachment(file.first, file.second, file.third)
                }
            }
        }
    }
    LaunchedEffect(contact.accountId) {
        chatViewModel.refresh()
        while (isActive) {
            delay(15_000)
            chatViewModel.refresh()
        }
    }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .windowInsetsPadding(WindowInsets.systemBars)
            .imePadding()
            .padding(16.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextButton(onClick = { chatViewModel.clearSelection() }) { Text("Back") }
            TextButton(onClick = { chatViewModel.refresh() }, enabled = !state.busy) {
                Text("Refresh")
            }
            TextButton(
                onClick = {
                    renameText = contact.displayName.orEmpty()
                    renaming = true
                },
                enabled = !state.busy,
            ) { Text("Rename") }
            TextButton(
                onClick = { deleting = true },
                enabled = !state.busy,
            ) { Text("Delete chat") }
            TextButton(
                onClick = { removingContact = true },
                enabled = !state.busy,
            ) { Text("Remove contact") }
            TextButton(
                onClick = { chatViewModel.setBlocked(contact, !state.blocked) },
                enabled = !state.busy,
            ) { Text(if (state.blocked) "Unblock" else "Block") }
            if (BuildConfig.SUPPORT_EMAIL.isNotBlank()) {
                TextButton(
                    onClick = { reportAbuse(context, contact) },
                    enabled = !state.busy,
                ) { Text("Report abuse") }
            }
        }
        Text(contactLabel(contact), style = MaterialTheme.typography.headlineSmall)
        Text(
            if (contact.remoteAddress != null) {
                "Remote address: ${contact.remoteAddress}"
            } else {
                "Routing id: ${contact.routingId}"
            },
            style = MaterialTheme.typography.bodySmall,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        if (contact.remoteAddress != null) {
            Text(
                "Remote organization. Messages are end-to-end encrypted and federated through your home server. Verify the safety number out of band before trusting this contact.",
                style = MaterialTheme.typography.bodySmall,
            )
        }
        if (state.busy) LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
        state.error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        attachmentError?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        state.notice?.let { Text(it) }
        if (state.blocked) {
            Text(
                "This contact is blocked locally. New messages are discarded. Unblock to message them.",
                color = MaterialTheme.colorScheme.error,
            )
        }
        val safety = state.safetyNumber
        if (safety == null) {
            Text("Send a message to establish an identity before verifying a safety number.")
        } else {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text("Safety number", style = MaterialTheme.typography.titleSmall)
                    Text(safety, fontFamily = FontFamily.Monospace)
                    state.safetyNumberScannable?.let { SafetyNumberQr(it) }
                    if (state.identityKeyChanged) {
                        Text(
                            "The remote identity key changed. Verify the safety number before marking it verified.",
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    Text(
                        if (state.identityVerified) {
                            "Identity marked verified on this device."
                        } else {
                            "Not verified. Compare this number in person or over another trusted channel."
                        },
                        style = MaterialTheme.typography.bodySmall,
                    )
                    if (!state.identityVerified) {
                        Button(
                            onClick = { chatViewModel.markIdentityVerified() },
                            enabled = !state.busy,
                        ) { Text("Mark verified") }
                    }
                }
            }
        }
        if (state.messages.isEmpty()) {
            Text("No messages in the retained 7-day window.")
        }
        state.messages.forEach { message ->
            MessageBubble(message, state.attachments[message.id], chatViewModel)
        }
        Spacer(modifier = Modifier.height(4.dp))
        TextButton(
            onClick = { picker.launch(arrayOf("*/*")) },
            enabled = !state.busy && !state.blocked,
        ) { Text("Attach file (max 4 MB)") }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = draft,
                onValueChange = { draft = it.take(8_000) },
                modifier = Modifier.weight(1f),
                label = { Text("Message") },
                enabled = !state.busy && !state.blocked,
            )
            Button(
                onClick = {
                    if (draft.isNotEmpty()) {
                        chatViewModel.sendMessage(draft)
                        draft = ""
                    }
                },
                enabled = !state.busy && !state.blocked && draft.isNotEmpty(),
            ) { Text("Send") }
        }
        if (removingContact) {
            AlertDialog(
                onDismissRequest = { removingContact = false },
                title = { Text("Remove contact?") },
                text = {
                    Text("This removes the local contact and deletes the retained local chat (messages and attachment ciphertext) on this device. It is not sent to the server. The contact can be re-added by routing id/QR or by its remote address.")
                },
                confirmButton = {
                    TextButton(
                        onClick = {
                            removingContact = false
                            NotificationHelper.cancel(context)
                            chatViewModel.removeContact(contact)
                        },
                        enabled = !state.busy,
                    ) { Text("Remove") }
                },
                dismissButton = {
                    TextButton(onClick = { removingContact = false }) { Text("Cancel") }
                },
            )
        }
        if (deleting) {
            AlertDialog(
                onDismissRequest = { deleting = false },
                title = { Text("Delete local chat?") },
                text = {
                    Text("This deletes retained messages and attachment ciphertext for this conversation on this device only. It is not sent to the server and cannot be undone. The contact remains in the local contact list.")
                },
                confirmButton = {
                    TextButton(
                        onClick = {
                            deleting = false
                            NotificationHelper.cancel(context)
                            chatViewModel.deleteConversation(contact)
                        },
                        enabled = !state.busy,
                    ) { Text("Delete") }
                },
                dismissButton = {
                    TextButton(onClick = { deleting = false }) { Text("Cancel") }
                },
            )
        }
        if (renaming) {
            AlertDialog(
                onDismissRequest = { renaming = false },
                title = { Text("Rename contact") },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("The local name stays on this device; it is not sent to the server.")
                        OutlinedTextField(
                            value = renameText,
                            onValueChange = { renameText = it.take(64) },
                            label = { Text("Local name") },
                            singleLine = true,
                        )
                    }
                },
                confirmButton = {
                    TextButton(
                        onClick = {
                            chatViewModel.rename(contact, renameText)
                            renaming = false
                        },
                        enabled = !state.busy,
                    ) { Text("Save") }
                },
                dismissButton = {
                    TextButton(onClick = { renaming = false }) { Text("Cancel") }
                },
            )
        }
    }
}

@Composable
private fun MessageBubble(
    message: LocalMessage,
    attachment: LocalAttachment?,
    chatViewModel: ChatViewModel,
) {
    val outgoing = message.direction == "outgoing"
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val saveLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument(
            attachment?.mimeType ?: "application/octet-stream",
        ),
    ) { uri ->
        if (uri != null && attachment != null) {
            scope.launch {
                val bytes = chatViewModel.decryptAttachment(message.id) ?: return@launch
                withContext(Dispatchers.IO) {
                    context.contentResolver.openOutputStream(uri)?.use { it.write(bytes) }
                }
            }
        }
    }
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = if (outgoing) Arrangement.End else Arrangement.Start,
    ) {
        Card(
            colors = CardDefaults.cardColors(
                containerColor = if (outgoing) {
                    MaterialTheme.colorScheme.primaryContainer
                } else {
                    MaterialTheme.colorScheme.surfaceVariant
                },
            ),
        ) {
            Column(modifier = Modifier.padding(10.dp)) {
                Text(message.body)
                if (attachment != null) {
                    TextButton(
                        onClick = {
                            saveLauncher.launch(attachment.fileName ?: "attachment")
                        },
                    ) { Text("Save") }
                }
                if (outgoing && message.status == "sending") {
                    TextButton(
                        onClick = { chatViewModel.retryAttachment(message.id) },
                    ) { Text("Retry") }
                }
                Text(
                    formatTime(message.sentAt) + " · " + message.status,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

private fun readAttachment(
    context: Context,
    uri: Uri,
): Triple<String?, String?, ByteArray>? {
    val name = context.contentResolver.query(
        uri,
        arrayOf(OpenableColumns.DISPLAY_NAME),
        null,
        null,
        null,
    )?.use { cursor ->
        if (cursor.moveToFirst()) cursor.getString(0) else null
    }?.substringAfterLast('/')
        ?.substringAfterLast('\\')
        ?.take(255)
        ?.takeIf { it.isNotBlank() }
    val mimeType = context.contentResolver.getType(uri)?.take(127)
    val input = context.contentResolver.openInputStream(uri) ?: return null
    val output = ByteArrayOutputStream()
    input.use { stream ->
        val buffer = ByteArray(64 * 1024)
        var total = 0
        while (true) {
            val read = stream.read(buffer)
            if (read < 0) break
            total += read
            if (total > AttachmentCodec.MAX_TRANSPORT_BYTES) return null
            output.write(buffer, 0, read)
        }
    }
    return Triple(name, mimeType, output.toByteArray())
}

private fun reportAbuse(context: Context, contact: LocalContact) {
    val email = BuildConfig.SUPPORT_EMAIL.trim()
    if (email.isEmpty()) {
        Toast.makeText(context, "Support email is not configured.", Toast.LENGTH_SHORT).show()
        return
    }
    val uri = Uri.parse(
        ReportAbuse.mailto(
            supportEmail = email,
            routingId = contact.routingId,
            appVersion = BuildConfig.VERSION_NAME,
            platform = "android",
        ),
    )
    try {
        context.startActivity(Intent(Intent.ACTION_SENDTO, uri))
    } catch (_: ActivityNotFoundException) {
        Toast.makeText(context, "No email app is available.", Toast.LENGTH_SHORT).show()
    }
}

private fun contactLabel(contact: LocalContact): String =
    contact.displayName?.takeIf { it.isNotBlank() }
        ?: contact.remoteAddress
        ?: "Account ${contact.accountId.take(8)}…"

private fun formatTime(epochMillis: Long): String =
    Instant.ofEpochMilli(epochMillis)
        .atZone(ZoneId.systemDefault())
        .toLocalTime()
        .format(DateTimeFormatter.ofPattern("HH:mm"))
