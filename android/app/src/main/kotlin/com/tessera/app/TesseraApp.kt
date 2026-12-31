package com.tessera.app

import android.graphics.Bitmap
import android.graphics.Color
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBars
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.tessera.core.auth.DeviceView
import com.tessera.core.auth.PasskeyView
import com.tessera.core.auth.RecoveryRequest

@Composable
fun TesseraApp(viewModel: AuthViewModel, chatViewModel: ChatViewModel) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    if (state.phase == AppPhase.Loading) {
        LoadingScreen()
        return
    }
    val nav = rememberNavController()
    androidx.compose.runtime.LaunchedEffect(state.phase) {
        if (state.phase == AppPhase.Welcome) chatViewModel.reset()
        val route = when (state.phase) {
            AppPhase.Welcome -> "welcome"
            AppPhase.Register -> "register"
            AppPhase.Login -> "login"
            AppPhase.Recovery -> "recovery"
            AppPhase.Home, AppPhase.Pending -> "app"
            AppPhase.Fatal -> "fatal"
            AppPhase.Loading -> null
        }
        if (route != null && nav.currentDestination?.route != route) {
            nav.navigate(route) {
                popUpTo(nav.graph.findStartDestination().id) {
                    inclusive = route == "welcome" || route == "app"
                }
                launchSingleTop = true
            }
        }
    }
    NavHost(navController = nav, startDestination = "welcome") {
        composable("welcome") { WelcomeScreen(viewModel, state) }
        composable("register") { RegisterScreen(viewModel, state) }
        composable("login") { LoginScreen(viewModel, state) }
        composable("recovery") { RecoveryScreen(viewModel, state) }
        composable("app") {
            if (state.phase == AppPhase.Pending) {
                PendingScreen(viewModel, state)
            } else {
                HomeScreen(viewModel, chatViewModel, state)
            }
        }
        composable("fatal") { FatalScreen(state.fatal) }
    }
}

@Composable
private fun ScreenLayout(
    title: String,
    onBack: (() -> Unit)?,
    content: @Composable ColumnScope.() -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .windowInsetsPadding(WindowInsets.systemBars)
            .imePadding()
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (onBack != null) {
            TextButton(onClick = onBack) { Text("Back") }
        }
        Text(title, style = MaterialTheme.typography.headlineMedium)
        content()
    }
}

@Composable
private fun LoadingScreen() {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .windowInsetsPadding(WindowInsets.systemBars)
            .padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        CircularProgressIndicator()
    }
}

@Composable
fun SetupErrorScreen(title: String, body: String) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .windowInsetsPadding(WindowInsets.systemBars)
            .padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text(title, style = MaterialTheme.typography.headlineMedium)
        Text(body)
    }
}

@Composable
private fun FatalScreen(message: String?) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .windowInsetsPadding(WindowInsets.systemBars)
            .padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text("Setup failed", style = MaterialTheme.typography.headlineMedium)
        Text(message ?: "The app could not initialize its local security state.")
    }
}

@Composable
private fun Banner(state: AppState, onDismissError: () -> Unit) {
    if (state.busy) {
        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
    }
    state.error?.let { error ->
        Card(
            colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.errorContainer,
            ),
        ) {
            Row(
                modifier = Modifier.padding(12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(error, modifier = Modifier.weight(1f))
                TextButton(onClick = onDismissError) { Text("Dismiss") }
            }
        }
    }
    state.notice?.let { notice ->
        Card(
            colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.secondaryContainer,
            ),
        ) {
            Text(notice, modifier = Modifier.padding(12.dp))
        }
    }
}

@Composable
private fun PrimaryButton(
    text: String,
    enabled: Boolean,
    onClick: () -> Unit,
) {
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = Modifier.fillMaxWidth(),
    ) { Text(text) }
}

@Composable
private fun CodeField(
    label: String,
    value: String,
    onChange: (String) -> Unit,
    enabled: Boolean,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        singleLine = true,
        enabled = enabled,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
        modifier = Modifier.fillMaxWidth(),
    )
}

@Composable
private fun WelcomeScreen(viewModel: AuthViewModel, state: AppState) {
    ScreenLayout(title = "Tessera", onBack = null) {
        Banner(state, viewModel::dismissError)
        Text("A secure messenger core. This build manages the account and its trusted devices; messaging is not included yet.")
        PrimaryButton("Create account", !state.busy) { viewModel.showRegister() }
        PrimaryButton("Sign in", !state.busy) { viewModel.showLogin() }
        PrimaryButton("Recover access", !state.busy) { viewModel.showRecovery() }
    }
}

@Composable
private fun RegisterScreen(viewModel: AuthViewModel, state: AppState) {
    BackHandler(enabled = !state.busy) { viewModel.cancelFlow() }
    ScreenLayout(
        title = "Create account",
        onBack = if (state.busy) null else ({ viewModel.cancelFlow() }),
    ) {
        Banner(state, viewModel::dismissError)
        when (state.register.step) {
            RegisterStep.Phone -> {
                var phone by rememberSaveable { mutableStateOf("") }
                Text("Step 1 of 6 · Phone")
                OutlinedTextField(
                    value = phone,
                    onValueChange = { phone = it },
                    label = { Text("Phone number (E.164)") },
                    singleLine = true,
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth(),
                )
                PrimaryButton("Send code", !state.busy && phone.isNotBlank()) {
                    viewModel.submitPhone(phone)
                }
            }
            RegisterStep.Sms -> {
                var code by rememberSaveable { mutableStateOf("") }
                Text("Step 2 of 6 · SMS verification")
                CodeField("6-digit SMS code", code, { code = it }, !state.busy)
                PrimaryButton("Verify code", !state.busy && code.length == 6) {
                    viewModel.verifySms(code)
                }
            }
            RegisterStep.Passkey -> {
                Text("Step 3 of 6 · Passkey")
                Text("Create a passkey in Android Credential Manager. The private key never leaves the authenticator.")
                PrimaryButton("Create passkey", !state.busy) { viewModel.createPasskey() }
            }
            RegisterStep.Totp -> {
                Text("Step 4 of 6 · Authenticator")
                Text("Add this secret to your authenticator app, then enter the current 6-digit code. The app does not generate the second factor on this device as a replacement.")
                val uri = state.register.totpUri
                if (uri == null) {
                    PrimaryButton("Generate TOTP setup", !state.busy) {
                        viewModel.prepareTotp()
                    }
                } else {
                    QrCode(uri, "TOTP setup QR code")
                    state.register.totpSecret?.let { secret ->
                        Text("TOTP secret", style = MaterialTheme.typography.titleSmall)
                        SelectionContainer {
                            Text(secret, fontFamily = FontFamily.Monospace, fontSize = 15.sp)
                        }
                        Text("otpauth URI", style = MaterialTheme.typography.titleSmall)
                        SelectionContainer {
                            Text(uri, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                        }
                    }
                    var code by rememberSaveable { mutableStateOf("") }
                    CodeField("6-digit authenticator code", code, { code = it }, !state.busy)
                    PrimaryButton("Confirm TOTP", !state.busy && code.length == 6) {
                        viewModel.confirmTotp(code)
                    }
                }
            }
            RegisterStep.Recovery -> {
                Text("Step 5 of 6 · Recovery codes")
                Text("These ten single-use codes are shown once. Store them offline. The server receives only Argon2id hashes.")
                if (state.register.recoveryCodes.isEmpty()) {
                    PrimaryButton("Generate recovery codes", !state.busy) {
                        viewModel.generateRecoveryCodes()
                    }
                } else {
                    SelectionContainer {
                        Column {
                            state.register.recoveryCodes.forEach { code ->
                                Text(code, fontFamily = FontFamily.Monospace, fontSize = 15.sp)
                            }
                        }
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(
                            checked = state.register.recoveryConfirmed,
                            onCheckedChange = viewModel::setRecoveryConfirmed,
                            enabled = !state.busy,
                        )
                        Text("I have stored these recovery codes offline")
                    }
                    PrimaryButton(
                        "Save hashes and continue",
                        !state.busy && state.register.recoveryConfirmed,
                    ) { viewModel.saveRecoveryCodes() }
                }
            }
            RegisterStep.Device -> {
                Text("Step 6 of 6 · Device")
                Text("Register this device's public Signal prekeys and DPoP key. The server never receives private keys.")
                PrimaryButton("Register this device", !state.busy) {
                    viewModel.registerDevice()
                }
            }
        }
    }
}

@Composable
private fun LoginScreen(viewModel: AuthViewModel, state: AppState) {
    BackHandler(enabled = !state.busy) { viewModel.cancelFlow() }
    ScreenLayout(title = "Sign in", onBack = if (state.busy) null else ({ viewModel.cancelFlow() })) {
        Banner(state, viewModel::dismissError)
        when (state.login.step) {
            LoginStep.Passkey -> {
                Text("Passkey")
                Text("Use the passkey stored by Android Credential Manager for this Tessera account.")
                PrimaryButton("Sign in with passkey", !state.busy) {
                    viewModel.signInWithPasskey()
                }
            }
            LoginStep.Totp -> {
                Text("TOTP")
                Text("Enter the current code from your authenticator. A new device remains pending until a trusted device approves it.")
                var code by rememberSaveable { mutableStateOf("") }
                CodeField("6-digit TOTP code", code, { code = it }, !state.busy)
                PrimaryButton("Sign in with TOTP", !state.busy && code.length == 6) {
                    viewModel.verifyLoginTotp(code)
                }
            }
        }
    }
}

@Composable
private fun PendingScreen(viewModel: AuthViewModel, state: AppState) {
    var confirmLogout by remember { mutableStateOf(false) }
    ScreenLayout(title = "Waiting for approval", onBack = null) {
        Banner(state, viewModel::dismissError)
        Text("This device is signed in but not yet trusted. A trusted device must approve it. This device cannot approve itself.")
        Text("Approval is checked by rotating the refresh session; no content is transmitted.")
        PrimaryButton("Check approval status", !state.busy) { viewModel.checkApproval() }
        PrimaryButton("Sign out and wipe local data", !state.busy) { confirmLogout = true }
    }
    if (confirmLogout) {
        AlertDialog(
            onDismissRequest = { confirmLogout = false },
            title = { Text("Sign out?") },
            text = { Text("Local auth tokens and local SQLCipher data will be removed. A pending server device may remain until a trusted device revokes it.") },
            confirmButton = {
                TextButton(onClick = {
                    confirmLogout = false
                    viewModel.logout()
                }) { Text("Confirm") }
            },
            dismissButton = {
                TextButton(onClick = { confirmLogout = false }) { Text("Cancel") }
            },
        )
    }
}

private enum class ConfirmKind { Logout, RevokeAll, RotateRecoveryCodes, ResetTotp, ClearHistory, DeleteAccount }

@Composable
private fun HomeScreen(
    authViewModel: AuthViewModel,
    chatViewModel: ChatViewModel,
    state: AppState,
) {
    var tab by rememberSaveable { mutableStateOf(0) }
    val chatState by chatViewModel.state.collectAsStateWithLifecycle()
    if (tab == 0 && chatState.selected != null) {
        ChatThreadScreen(chatViewModel, chatState)
        return
    }
    ScreenLayout(title = if (tab == 0) "Chats" else "Account", onBack = null) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextButton(onClick = { tab = 0 }) { Text("Chats") }
            TextButton(onClick = { tab = 1 }) { Text("Account") }
        }
        if (tab == 0) {
            ChatListContent(chatViewModel, chatState)
        } else {
            AccountContent(authViewModel, chatViewModel, state)
        }
    }
}

@Composable
private fun AccountContent(
    viewModel: AuthViewModel,
    chatViewModel: ChatViewModel,
    state: AppState,
) {
    val context = LocalContext.current
    var confirm by remember { mutableStateOf<ConfirmKind?>(null) }
    var renameTarget by remember { mutableStateOf<DeviceView?>(null) }
    var renameText by remember { mutableStateOf("") }
    var renamePasskeyTarget by remember { mutableStateOf<PasskeyView?>(null) }
    var renamePasskeyText by remember { mutableStateOf("") }
    var cancelRecoveryTarget by remember { mutableStateOf<RecoveryRequest?>(null) }
    Banner(state, viewModel::dismissError)
    Text("Devices", style = MaterialTheme.typography.titleLarge)
        PrimaryButton("Refresh devices", !state.busy) { viewModel.refreshDevices() }
        if (state.home.devices.isEmpty()) {
            Text("No devices returned by the server.")
        }
        state.home.devices.forEach { device ->
            DeviceRow(
                device = device,
                busy = state.busy,
                onApprove = { viewModel.startStepUp("device.approve", device.id) },
                onRevoke = { viewModel.startStepUp("device.revoke", device.id) },
                onRename = {
                    renameTarget = device
                    renameText = device.deviceName.orEmpty()
                },
            )
        }
        Text("Passkeys", style = MaterialTheme.typography.titleLarge)
        if (state.home.passkeys.isEmpty()) {
            Text("No passkeys returned by the server.")
        }
        state.home.passkeys.forEachIndexed { index, passkey ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        passkey.label ?: "Passkey ${index + 1}",
                        style = MaterialTheme.typography.titleMedium,
                    )
                    Text("Created: ${passkey.createdAt?.toString()?.take(10) ?: "unknown"}")
                    Text("Last used: ${passkey.lastUsedAt?.toString()?.take(10) ?: "never"}")
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = {
                                renamePasskeyTarget = passkey
                                renamePasskeyText = passkey.label.orEmpty()
                            },
                            enabled = !state.busy,
                        ) { Text("Rename") }
                        if (state.home.passkeys.size > 1) {
                            Button(
                                onClick = { viewModel.startStepUp("passkey.remove", passkey.id) },
                                enabled = !state.busy,
                            ) { Text("Remove") }
                        }
                    }
                }
            }
        }
        Text("Pending recovery requests", style = MaterialTheme.typography.titleLarge)
        if (state.home.recoveryRequests.isEmpty()) {
            Text("No pending recovery requests.")
        }
        state.home.recoveryRequests.forEach { request ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text("Requested: ${request.requestedAt.toString().take(16)}")
                    Text("Claim allowed after: ${request.notBefore.toString().take(16)}")
                    Button(
                        onClick = { cancelRecoveryTarget = request },
                        enabled = !state.busy,
                    ) { Text("Cancel recovery") }
                }
            }
        }
        PrimaryButton("Revoke all other devices", !state.busy) { confirm = ConfirmKind.RevokeAll }
        PrimaryButton("Rotate recovery codes", !state.busy) { confirm = ConfirmKind.RotateRecoveryCodes }
        PrimaryButton("Add backup passkey", !state.busy) {
            viewModel.startStepUp("passkey.add", null)
        }
        PrimaryButton("Reset authenticator (TOTP)", !state.busy) { confirm = ConfirmKind.ResetTotp }
        PrimaryButton("Clear retained chat history", !state.busy) { confirm = ConfirmKind.ClearHistory }
        PrimaryButton("Delete account", !state.busy) { confirm = ConfirmKind.DeleteAccount }
    PrimaryButton("Sign out and wipe local data", !state.busy) { confirm = ConfirmKind.Logout }
    when (confirm) {
        ConfirmKind.Logout -> AlertDialog(
            onDismissRequest = { confirm = null },
            title = { Text("Sign out?") },
            text = { Text("Local auth tokens and local SQLCipher data will be removed. The server will revoke the refresh session. This cannot be undone.") },
            confirmButton = {
                TextButton(onClick = {
                    confirm = null
                    viewModel.logout()
                }) { Text("Confirm") }
            },
            dismissButton = { TextButton(onClick = { confirm = null }) { Text("Cancel") } },
        )
        ConfirmKind.RevokeAll -> AlertDialog(
            onDismissRequest = { confirm = null },
            title = { Text("Revoke all other devices?") },
            text = { Text("All other devices will be revoked. This device remains trusted. The action requires passkey + TOTP.") },
            confirmButton = {
                TextButton(onClick = {
                    confirm = null
                    viewModel.startStepUp("device.revoke_all", null)
                }) { Text("Confirm") }
            },
            dismissButton = { TextButton(onClick = { confirm = null }) { Text("Cancel") } },
        )
        ConfirmKind.RotateRecoveryCodes -> AlertDialog(
            onDismissRequest = { confirm = null },
            title = { Text("Rotate recovery codes?") },
            text = { Text("All old recovery codes become invalid. Ten new codes are generated on this device and only Argon2id hashes are sent. The action requires passkey + TOTP.") },
            confirmButton = {
                TextButton(onClick = {
                    confirm = null
                    viewModel.startStepUp("recovery.rotate", null)
                }) { Text("Confirm") }
            },
            dismissButton = { TextButton(onClick = { confirm = null }) { Text("Cancel") } },
        )
        ConfirmKind.ResetTotp -> AlertDialog(
            onDismissRequest = { confirm = null },
            title = { Text("Reset authenticator?") },
            text = { Text("Your current TOTP factor must be confirmed first with passkey + current code. A new secret will then be generated and must be confirmed with a code from the new authenticator before the old secret is replaced.") },
            confirmButton = {
                TextButton(onClick = {
                    confirm = null
                    viewModel.startStepUp("totp.reset", null)
                }) { Text("Confirm") }
            },
            dismissButton = { TextButton(onClick = { confirm = null }) { Text("Cancel") } },
        )
        ConfirmKind.ClearHistory -> AlertDialog(
            onDismissRequest = { confirm = null },
            title = { Text("Clear retained chat history?") },
            text = { Text("All retained local messages and attachment ciphertext are deleted on this device. Contacts and Signal sessions remain. Nothing is sent to the server. This cannot be undone.") },
            confirmButton = {
                TextButton(onClick = {
                    confirm = null
                    NotificationHelper.cancel(context)
                    chatViewModel.clearHistory()
                }) { Text("Clear") }
            },
            dismissButton = { TextButton(onClick = { confirm = null }) { Text("Cancel") } },
        )
        ConfirmKind.DeleteAccount -> AlertDialog(
            onDismissRequest = { confirm = null },
            title = { Text("Delete account?") },
            text = { Text("This removes account/device metadata and queued envelopes on the server, then wipes local data. This cannot be undone.") },
            confirmButton = {
                TextButton(onClick = {
                    confirm = null
                    viewModel.startStepUp("account.delete", null)
                }) { Text("Confirm") }
            },
            dismissButton = { TextButton(onClick = { confirm = null }) { Text("Cancel") } },
        )
        null -> Unit
    }
    renameTarget?.let { device ->
        AlertDialog(
            onDismissRequest = { renameTarget = null },
            title = { Text("Rename device") },
            text = {
                OutlinedTextField(
                    value = renameText,
                    onValueChange = { renameText = it.take(64) },
                    label = { Text("Device name") },
                    singleLine = true,
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        viewModel.renameDevice(device.id, renameText)
                        renameTarget = null
                    },
                    enabled = !state.busy && renameText.isNotBlank(),
                ) { Text("Save") }
            },
            dismissButton = {
                TextButton(onClick = { renameTarget = null }) { Text("Cancel") }
            },
        )
    }
    renamePasskeyTarget?.let { passkey ->
        AlertDialog(
            onDismissRequest = { renamePasskeyTarget = null },
            title = { Text("Rename passkey") },
            text = {
                OutlinedTextField(
                    value = renamePasskeyText,
                    onValueChange = { renamePasskeyText = it.take(64) },
                    label = { Text("Passkey label") },
                    singleLine = true,
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        viewModel.renamePasskey(passkey.id, renamePasskeyText)
                        renamePasskeyTarget = null
                    },
                    enabled = !state.busy && renamePasskeyText.isNotBlank(),
                ) { Text("Save") }
            },
            dismissButton = {
                TextButton(onClick = { renamePasskeyTarget = null }) { Text("Cancel") }
            },
        )
    }
    cancelRecoveryTarget?.let { request ->
        AlertDialog(
            onDismissRequest = { cancelRecoveryTarget = null },
            title = { Text("Cancel recovery request?") },
            text = { Text("The pending account recovery request will be cancelled. If the request was not initiated by you, also revoke other devices and rotate credentials.") },
            confirmButton = {
                TextButton(onClick = {
                    viewModel.cancelRecovery(request.requestId)
                    cancelRecoveryTarget = null
                }) { Text("Cancel recovery") }
            },
            dismissButton = {
                TextButton(onClick = { cancelRecoveryTarget = null }) { Text("Keep") }
            },
        )
    }
    state.stepUp?.let { prompt ->
        StepUpDialog(viewModel, prompt, state.busy)
    }
    state.totpReset?.let { prompt ->
        TotpResetDialog(viewModel, prompt, state.busy)
    }
    if (state.rotatedRecoveryCodes.isNotEmpty()) {
        AlertDialog(
            onDismissRequest = viewModel::dismissRotatedRecoveryCodes,
            title = { Text("New recovery codes") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("These ten single-use codes are shown once. Store them offline; old codes no longer work.")
                    SelectionContainer {
                        Column {
                            state.rotatedRecoveryCodes.forEach { code ->
                                Text(code, fontFamily = FontFamily.Monospace, fontSize = 15.sp)
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = viewModel::dismissRotatedRecoveryCodes) {
                    Text("I stored them")
                }
            },
        )
    }
}

@Composable
private fun DeviceRow(
    device: DeviceView,
    busy: Boolean,
    onApprove: () -> Unit,
    onRevoke: () -> Unit,
    onRename: () -> Unit,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(device.deviceName ?: "Unnamed device", style = MaterialTheme.typography.titleMedium)
            Text(
                when (device.status) {
                    "active" -> "Active"
                    "pending" -> "Pending"
                    "revoked" -> "Revoked"
                    else -> device.status
                },
            )
            if (device.current) Text("This device")
            if (device.status == "pending") {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = onApprove, enabled = !busy) { Text("Approve") }
                    Button(onClick = onRevoke, enabled = !busy) { Text("Revoke") }
                }
            } else if (device.status == "active" && !device.current) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = onRename, enabled = !busy) { Text("Rename") }
                    Button(onClick = onRevoke, enabled = !busy) { Text("Revoke") }
                }
            }
            if (device.status == "pending" || device.current) {
                Button(onClick = onRename, enabled = !busy) { Text("Rename") }
            }
        }
    }
}

private fun stepUpActionLabel(action: String): String = when (action) {
    "device.approve" -> "Approve device"
    "device.revoke" -> "Revoke device"
    "device.revoke_all" -> "Revoke all other devices"
    "account.delete" -> "Delete account"
    "recovery.rotate" -> "Rotate recovery codes"
    "totp.reset" -> "Reset authenticator"
    "passkey.add" -> "Add backup passkey"
    "passkey.remove" -> "Remove passkey"
    else -> action
}

@Composable
private fun StepUpDialog(
    viewModel: AuthViewModel,
    prompt: StepUpPrompt,
    busy: Boolean,
) {
    var code by rememberSaveable(prompt.flowId) { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = { if (!busy) viewModel.cancelStepUp() },
        title = { Text("Confirm with passkey + TOTP") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Action: ${stepUpActionLabel(prompt.action)}")
                CodeField("Current 6-digit TOTP code", code, { code = it }, !busy)
            }
        },
        confirmButton = {
            TextButton(
                onClick = { viewModel.confirmStepUp(code) },
                enabled = !busy && code.length == 6,
            ) { Text("Passkey and confirm") }
        },
        dismissButton = {
            TextButton(onClick = viewModel::cancelStepUp, enabled = !busy) { Text("Cancel") }
        },
    )
}

@Composable
private fun TotpResetDialog(
    viewModel: AuthViewModel,
    prompt: TotpResetPrompt,
    busy: Boolean,
) {
    var code by rememberSaveable(prompt.secret) { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = { if (!busy) viewModel.cancelTotpReset() },
        title = { Text("Confirm new authenticator") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Add this secret to the new authenticator, then enter a code from it. The old TOTP secret is replaced only after the new code is accepted.")
                QrCode(prompt.uri, "New TOTP setup QR code")
                SelectionContainer {
                    Text(prompt.secret, fontFamily = FontFamily.Monospace)
                }
                CodeField("New 6-digit TOTP code", code, { code = it }, !busy)
            }
        },
        confirmButton = {
            TextButton(
                onClick = { viewModel.confirmTotpReset(code) },
                enabled = !busy && code.length == 6,
            ) { Text("Confirm") }
        },
        dismissButton = {
            TextButton(onClick = viewModel::cancelTotpReset, enabled = !busy) {
                Text("Cancel")
            }
        },
    )
}

@Composable
private fun RecoveryScreen(viewModel: AuthViewModel, state: AppState) {
    val back: () -> Unit = {
        if (state.recovery.mode == RecoveryMode.Choose) viewModel.cancelFlow()
        else viewModel.resetRecovery()
    }
    BackHandler(enabled = !state.busy) { back() }
    ScreenLayout(title = "Recover access", onBack = if (state.busy) null else back) {
        Banner(state, viewModel::dismissError)
        when (state.recovery.mode) {
            RecoveryMode.Choose -> {
                PrimaryButton("Lost passkey", !state.busy) { viewModel.startLostPasskey() }
                PrimaryButton("Lost authenticator", !state.busy) { viewModel.beginLostTotpPasskey() }
                PrimaryButton("Lost both factors (72h recovery)", !state.busy) {
                    viewModel.beginFullRecovery()
                }
                Text("Full recovery requires two unused recovery codes and the phone number; old factors and devices are reset after the 72-hour delay.")
            }
            RecoveryMode.FullRecoveryStart -> {
                Text("Lost both factors")
                Text("Two unused recovery codes and the phone number start a delayed full-account recovery. A trusted device can cancel during the wait.")
                var phone by rememberSaveable { mutableStateOf("") }
                var code1 by rememberSaveable { mutableStateOf("") }
                var code2 by rememberSaveable { mutableStateOf("") }
                OutlinedTextField(
                    value = phone,
                    onValueChange = { phone = it },
                    label = { Text("Phone number (E.164)") },
                    singleLine = true,
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = code1,
                    onValueChange = { code1 = it },
                    label = { Text("Recovery code 1") },
                    singleLine = true,
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = code2,
                    onValueChange = { code2 = it },
                    label = { Text("Recovery code 2") },
                    singleLine = true,
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth(),
                )
                PrimaryButton("Start 72h recovery", !state.busy) {
                    viewModel.startFullRecovery(phone, code1, code2)
                }
            }
            RecoveryMode.FullRecoveryWaiting -> {
                Text("Full recovery requested")
                Text("Claim becomes available at ${state.recovery.notBefore ?: "the server-provided time"}. Old devices and factors stay active until claim.")
                Text("A trusted device can cancel this request from its pending recovery list.")
                PrimaryButton("Claim recovery", !state.busy) {
                    viewModel.claimFullRecovery()
                }
            }
            RecoveryMode.LostPasskey -> {
                Text("Lost passkey")
                Text("Use your phone, current TOTP code and one unused recovery code. A replacement passkey is enrolled; old passkeys are removed.")
                var phone by rememberSaveable { mutableStateOf("") }
                var totp by rememberSaveable { mutableStateOf("") }
                var recoveryCode by rememberSaveable { mutableStateOf("") }
                OutlinedTextField(
                    value = phone,
                    onValueChange = { phone = it },
                    label = { Text("Phone number (E.164)") },
                    singleLine = true,
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth(),
                )
                CodeField("Current 6-digit TOTP code", totp, { totp = it }, !state.busy)
                OutlinedTextField(
                    value = recoveryCode,
                    onValueChange = { recoveryCode = it },
                    label = { Text("Recovery code") },
                    singleLine = true,
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth(),
                )
                PrimaryButton(
                    "Verify and create replacement passkey",
                    !state.busy && phone.isNotBlank() && totp.length == 6 && recoveryCode.length >= 8,
                ) { viewModel.recoverLostPasskey(phone, totp, recoveryCode) }
                PrimaryButton("Use SMS fallback", !state.busy) {
                    viewModel.beginLostPasskeySms()
                }
            }
            RecoveryMode.LostPasskeySmsPhone -> {
                Text("Lost passkey · SMS fallback")
                Text("Verify the current TOTP first; SMS is then sent to the registered phone. The SMS only opens a recovery ticket for a replacement passkey.")
                var phone by rememberSaveable { mutableStateOf("") }
                var totp by rememberSaveable { mutableStateOf("") }
                OutlinedTextField(
                    value = phone,
                    onValueChange = { phone = it.take(32) },
                    label = { Text("Registered phone (+E.164)") },
                    singleLine = true,
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth(),
                )
                CodeField("Current 6-digit TOTP code", totp, { totp = it }, !state.busy)
                PrimaryButton(
                    "Verify TOTP and send SMS code",
                    !state.busy && phone.isNotBlank() && totp.length == 6,
                ) { viewModel.startLostPasskeySms(phone, totp) }
                PrimaryButton("Use recovery code instead", !state.busy) {
                    viewModel.startLostPasskey()
                }
            }
            RecoveryMode.LostPasskeySmsCode -> {
                Text("Lost passkey · SMS fallback")
                Text("Enter the SMS code, then create a replacement passkey.")
                var code by rememberSaveable { mutableStateOf("") }
                CodeField("6-digit SMS code", code, { code = it }, !state.busy)
                PrimaryButton(
                    "Verify SMS and create replacement passkey",
                    !state.busy && code.length == 6,
                ) { viewModel.verifyLostPasskeySms(code) }
                PrimaryButton("Use recovery code instead", !state.busy) {
                    viewModel.startLostPasskey()
                }
            }
            RecoveryMode.LostTotpPasskey -> {
                Text("Lost authenticator")
                Text("Use your passkey, then one unused recovery code, to replace the authenticator secret.")
                PrimaryButton("Verify with passkey", !state.busy) {
                    viewModel.beginLostTotpPasskey()
                }
            }
            RecoveryMode.LostTotpCode -> {
                Text("Lost authenticator")
                var recoveryCode by rememberSaveable { mutableStateOf("") }
                OutlinedTextField(
                    value = recoveryCode,
                    onValueChange = { recoveryCode = it },
                    label = { Text("Recovery code") },
                    singleLine = true,
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth(),
                )
                PrimaryButton(
                    "Use recovery code and generate TOTP",
                    !state.busy && recoveryCode.length >= 8,
                ) { viewModel.recoverLostTotp(recoveryCode) }
                PrimaryButton("Use SMS fallback", !state.busy) {
                    viewModel.beginLostTotpSmsPhone()
                }
            }
            RecoveryMode.LostTotpSmsPhone -> {
                Text("SMS fallback")
                Text("This sends a code to the phone already registered for this account. SMS is a recovery fallback: it opens only TOTP replacement, never a normal login. Use it only if recovery codes are unavailable.")
                var phone by rememberSaveable { mutableStateOf("") }
                OutlinedTextField(
                    value = phone,
                    onValueChange = { phone = it.take(32) },
                    label = { Text("Registered phone (+E.164)") },
                    singleLine = true,
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth(),
                )
                PrimaryButton(
                    "Send SMS code",
                    !state.busy && phone.isNotBlank(),
                ) { viewModel.startLostTotpSms(phone) }
                PrimaryButton("Use recovery code instead", !state.busy) {
                    viewModel.showLostTotpCode()
                }
            }
            RecoveryMode.LostTotpSmsCode -> {
                Text("SMS fallback")
                Text("Enter the code sent to the registered phone. After verification you will enroll a new authenticator.")
                var code by rememberSaveable { mutableStateOf("") }
                CodeField("6-digit SMS code", code, { code = it }, !state.busy)
                PrimaryButton(
                    "Verify SMS and generate TOTP",
                    !state.busy && code.length == 6,
                ) { viewModel.verifyLostTotpSms(code) }
                PrimaryButton("Use recovery code instead", !state.busy) {
                    viewModel.showLostTotpCode()
                }
            }
            RecoveryMode.LostTotpTotp -> {
                Text("Lost authenticator")
                state.recovery.totpUri?.let { uri ->
                    QrCode(uri, "TOTP setup QR code")
                    state.recovery.totpSecret?.let { secret ->
                        Text("TOTP secret", style = MaterialTheme.typography.titleSmall)
                        SelectionContainer {
                            Text(secret, fontFamily = FontFamily.Monospace, fontSize = 15.sp)
                        }
                    }
                    var code by rememberSaveable { mutableStateOf("") }
                    CodeField("6-digit authenticator code", code, { code = it }, !state.busy)
                    PrimaryButton("Confirm new TOTP", !state.busy && code.length == 6) {
                        viewModel.confirmLostTotp(code)
                    }
                }
            }
            RecoveryMode.Done -> {
                Text("Replacement passkey enrolled. Sign in again.")
                PrimaryButton("Go to sign in", !state.busy) { viewModel.showLogin() }
            }
        }
    }
}

@Composable
fun QrCode(uri: String, contentDescription: String = "QR code") {
    QrBitmap(
        bitmap = remember(uri) { encodeQrText(uri) },
        contentDescription = contentDescription,
    )
}

@Composable
fun SafetyNumberQr(data: ByteArray) {
    QrBitmap(
        bitmap = remember(data.contentHashCode()) { encodeQrBytes(data) },
        contentDescription = "Safety number QR code",
    )
}

@Composable
private fun QrBitmap(bitmap: Bitmap?, contentDescription: String) {
    if (bitmap != null) {
        Image(
            bitmap = bitmap.asImageBitmap(),
            contentDescription = contentDescription,
            contentScale = ContentScale.Fit,
            modifier = Modifier.size(220.dp),
        )
    } else {
        Text("QR code could not be generated.")
    }
}

private fun encodeQrText(text: String): Bitmap? {
    if (text.isEmpty()) return null
    return runCatching {
        bitmapFromMatrix(
            QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 512, 512)
        )
    }.getOrNull()
}

private fun encodeQrBytes(bytes: ByteArray): Bitmap? {
    if (bytes.isEmpty()) return null
    return runCatching {
        // QRCodeWriter/Encoder only accept String; ISO-8859-1 maps each byte
        // 1:1 and the CHARACTER_SET hint makes the encoder preserve the raw
        // Signal scannable bytes (matching the iOS data QR).
        val text = String(bytes, Charsets.ISO_8859_1)
        val hints = mapOf(EncodeHintType.CHARACTER_SET to "ISO-8859-1")
        bitmapFromMatrix(
            QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 512, 512, hints)
        )
    }.getOrNull()
}

private fun bitmapFromMatrix(matrix: com.google.zxing.common.BitMatrix): Bitmap {
    val pixels = IntArray(matrix.width * matrix.height)
    for (y in 0 until matrix.height) {
        for (x in 0 until matrix.width) {
            pixels[y * matrix.width + x] =
                if (matrix.get(x, y)) Color.BLACK else Color.WHITE
        }
    }
    return Bitmap.createBitmap(
        pixels,
        matrix.width,
        matrix.height,
        Bitmap.Config.ARGB_8888,
    )
}
