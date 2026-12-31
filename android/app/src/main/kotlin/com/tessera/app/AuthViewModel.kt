package com.tessera.app

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.tessera.core.auth.AuthApiException
import com.tessera.core.auth.AuthProtocolException
import com.tessera.core.auth.AuthTokenStore
import com.tessera.core.auth.AuthTokens
import com.tessera.core.auth.DeviceView
import com.tessera.core.auth.PasskeyView
import com.tessera.core.auth.PendingRecoveryRequest
import com.tessera.core.auth.RecoveryCodes
import com.tessera.core.auth.RecoveryRequest
import com.tessera.core.auth.RecoveryRequestStore
import com.tessera.core.auth.TotpGenerator
import com.tessera.core.storage.HardwareKeyUnavailableException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class AppPhase {
    Loading, Welcome, Register, Login, Recovery, Home, Pending, Fatal,
}

enum class RegisterStep { Phone, Sms, Passkey, Totp, Recovery, Device }

enum class LoginStep { Passkey, Totp }

enum class RecoveryMode {
    Choose,
    LostPasskey,
    LostPasskeySmsPhone,
    LostPasskeySmsCode,
    LostTotpPasskey,
    LostTotpCode,
    LostTotpSmsPhone,
    LostTotpSmsCode,
    LostTotpTotp,
    FullRecoveryStart,
    FullRecoveryWaiting,
    Done,
}

data class RegisterUiState(
    val step: RegisterStep = RegisterStep.Phone,
    val phone: String = "",
    val challengeId: String? = null,
    val ticket: String? = null,
    val accountId: String? = null,
    val totpSecret: String? = null,
    val totpUri: String? = null,
    val recoveryCodes: List<String> = emptyList(),
    val recoveryHashes: List<String> = emptyList(),
    val recoveryConfirmed: Boolean = false,
)

data class LoginUiState(
    val step: LoginStep = LoginStep.Passkey,
    val ticket: String? = null,
    val accountId: String? = null,
    val suggestedDeviceId: Int? = null,
)

data class RecoveryUiState(
    val mode: RecoveryMode = RecoveryMode.Choose,
    val loginTicket: String? = null,
    val accountId: String? = null,
    val phone: String? = null,
    val smsChallengeId: String? = null,
    val recoveryTicket: String? = null,
    val totpSecret: String? = null,
    val totpUri: String? = null,
    val requestId: String? = null,
    val claimSecret: String? = null,
    val notBefore: String? = null,
    val completed: Boolean = false,
)

data class HomeUiState(
    val devices: List<DeviceView> = emptyList(),
    val passkeys: List<PasskeyView> = emptyList(),
    val recoveryRequests: List<RecoveryRequest> = emptyList(),
)

data class StepUpPrompt(
    val action: String,
    val targetDeviceId: String?,
    val flowId: String,
    val assertionJson: String,
)

data class TotpResetPrompt(
    val secret: String,
    val uri: String,
    val stepUpToken: String,
)

data class AppState(
    val phase: AppPhase = AppPhase.Loading,
    val busy: Boolean = false,
    val error: String? = null,
    val notice: String? = null,
    val fatal: String? = null,
    val register: RegisterUiState = RegisterUiState(),
    val login: LoginUiState = LoginUiState(),
    val recovery: RecoveryUiState = RecoveryUiState(),
    val home: HomeUiState = HomeUiState(),
    val stepUp: StepUpPrompt? = null,
    val rotatedRecoveryCodes: List<String> = emptyList(),
    val totpReset: TotpResetPrompt? = null,
)

class AuthViewModel(
    private val auth: AuthGateway,
    private val credentials: AuthTokenStore,
    private val devices: DeviceProvisioner,
    private val preferences: SessionPreferences,
    private val recoveryStore: RecoveryRequestStore,
    private val push: PushRegistrar,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val defaultDispatcher: CoroutineDispatcher = Dispatchers.Default,
) : ViewModel() {
    private val _state = MutableStateFlow(AppState())
    val state: StateFlow<AppState> = _state.asStateFlow()

    @Volatile
    private var passkeys: PasskeyProvider? = null
    private var initialized = false

    fun setPasskeyProvider(provider: PasskeyProvider) {
        passkeys = provider
    }

    fun initialize() {
        if (initialized) return
        initialized = true
        viewModelScope.launch {
            try {
                val tokens = withContext(ioDispatcher) { credentials.load() }
                if (tokens == null) {
                    _state.value = AppState(phase = AppPhase.Welcome)
                    return@launch
                }
                val accountId = preferences.accountId()
                val deviceId = preferences.deviceId()
                val status = preferences.deviceStatus()
                if (accountId.isNullOrBlank() || deviceId !in 1..127 ||
                    (status != "active" && status != "pending")
                ) {
                    withContext(ioDispatcher) {
                        runCatching { credentials.clear() }
                        runCatching { devices.wipe() }
                    }
                    preferences.clear()
                    _state.value = AppState(phase = AppPhase.Welcome)
                    return@launch
                }
                withContext(ioDispatcher) { devices.ensureOpen(accountId, deviceId) }
                if (status == "active") {
                    _state.value = AppState(phase = AppPhase.Home)
                    refreshDevices()
                    syncPush()
                } else {
                    _state.value = AppState(phase = AppPhase.Pending)
                }
            } catch (error: HardwareKeyUnavailableException) {
                _state.value = AppState(
                    phase = AppPhase.Fatal,
                    fatal = "Hardware-backed Keystore is required but unavailable.",
                )
            } catch (error: Exception) {
                _state.value = AppState(
                    phase = AppPhase.Fatal,
                    fatal = mapError(error),
                )
            }
        }
    }

    // ------------------------------------------------------------------
    // Navigation and navigation state
    // ------------------------------------------------------------------

    fun showWelcome() {
        clearSensitive()
        _state.value = AppState(phase = AppPhase.Welcome)
    }

    fun showRegister() {
        if (_state.value.busy) return
        viewModelScope.launch {
            _state.value = _state.value.copy(busy = true, error = null, notice = null)
            // Creating a new account must never inherit a previous account's
            // SQLCipher identity/sessions/history, even if an earlier logout
            // was interrupted or the UI was reached in an unexpected state.
            withContext(ioDispatcher) {
                runCatching { credentials.clear() }
                runCatching { devices.wipe() }
            }
            preferences.clear()
            _state.value = AppState(phase = AppPhase.Register, register = RegisterUiState())
        }
    }

    fun showLogin() {
        _state.value = AppState(phase = AppPhase.Login, login = LoginUiState())
    }

    fun showRecovery() {
        val pending = runCatching { recoveryStore.load() }.getOrNull()
        val recovery = if (pending != null) {
            RecoveryUiState(
                mode = RecoveryMode.FullRecoveryWaiting,
                requestId = pending.requestId,
                claimSecret = pending.claimSecret,
                notBefore = pending.notBefore,
            )
        } else {
            RecoveryUiState()
        }
        _state.value = AppState(phase = AppPhase.Recovery, recovery = recovery)
    }

    fun beginFullRecovery() {
        _state.value = _state.value.copy(
            recovery = RecoveryUiState(mode = RecoveryMode.FullRecoveryStart),
        )
    }

    fun cancelFlow() {
        showWelcome()
    }

    // ------------------------------------------------------------------
    // Registration
    // ------------------------------------------------------------------

    fun submitPhone(phone: String) {
        runOperation {
            val started = withContext(ioDispatcher) { auth.startSms(phone.trim()) }
            _state.value = _state.value.copy(
                register = _state.value.register.copy(
                    phone = phone.trim(),
                    challengeId = started.challengeId,
                    step = RegisterStep.Sms,
                ),
            )
        }
    }

    fun verifySms(code: String) {
        val challengeId = _state.value.register.challengeId ?: return
        runOperation {
            val verified = withContext(ioDispatcher) { auth.verifySms(challengeId, code.trim()) }
            if (verified.mode != "registration" || verified.ticket == null) {
                throw PasskeyException("An account already exists for this phone. Use Sign in.")
            }
            _state.value = _state.value.copy(
                register = _state.value.register.copy(
                    ticket = verified.ticket,
                    step = RegisterStep.Passkey,
                ),
            )
        }
    }

    fun createPasskey() {
        val ticket = _state.value.register.ticket ?: return
        runOperation {
            val options = withContext(ioDispatcher) {
                auth.beginPasskeyRegistration(ticket)
            }
            val accountId = WebAuthnJson.accountIdFromRegistrationOptions(options.optionsJson)
            val provider = requirePasskeys()
            val response = provider.create(options.optionsJson)
            withContext(ioDispatcher) {
                auth.completePasskeyRegistration(options.flowId, response)
            }
            _state.value = _state.value.copy(
                register = _state.value.register.copy(
                    accountId = accountId,
                    step = RegisterStep.Totp,
                ),
            )
        }
    }

    fun prepareTotp() {
        val ticket = _state.value.register.ticket ?: return
        val accountId = _state.value.register.accountId ?: return
        runOperation {
            val secret = TotpGenerator.generateSecret()
            withContext(ioDispatcher) { auth.enrollTotp(ticket, secret) }
            _state.value = _state.value.copy(
                register = _state.value.register.copy(
                    totpSecret = secret,
                    totpUri = otpAuthUri(accountId, secret),
                ),
            )
        }
    }

    fun confirmTotp(code: String) {
        val ticket = _state.value.register.ticket ?: return
        runOperation {
            withContext(ioDispatcher) { auth.confirmTotp(ticket, code.trim()) }
            _state.value = _state.value.copy(
                register = _state.value.register.copy(
                    step = RegisterStep.Recovery,
                    totpSecret = null,
                    totpUri = null,
                ),
            )
        }
    }

    fun generateRecoveryCodes() {
        runOperation {
            val generated = withContext(defaultDispatcher) { RecoveryCodes.generate() }
            _state.value = _state.value.copy(
                register = _state.value.register.copy(
                    recoveryCodes = generated.codes,
                    recoveryHashes = generated.hashes,
                    recoveryConfirmed = false,
                ),
            )
        }
    }

    fun setRecoveryConfirmed(confirmed: Boolean) {
        _state.value = _state.value.copy(
            register = _state.value.register.copy(recoveryConfirmed = confirmed),
        )
    }

    fun saveRecoveryCodes() {
        val ticket = _state.value.register.ticket ?: return
        val register = _state.value.register
        if (!register.recoveryConfirmed) {
            _state.value = _state.value.copy(error = "Confirm that you saved the recovery codes.")
            return
        }
        runOperation {
            withContext(ioDispatcher) {
                auth.storeRecoveryCodes(ticket, register.recoveryHashes)
            }
            _state.value = _state.value.copy(
                register = _state.value.register.copy(
                    step = RegisterStep.Device,
                    recoveryCodes = emptyList(),
                    recoveryHashes = emptyList(),
                    recoveryConfirmed = false,
                ),
            )
        }
    }

    fun registerDevice() {
        val register = _state.value.register
        val ticket = register.ticket ?: return
        val accountId = register.accountId ?: return
        runOperation {
            // The server assigns the final signal device id; this local id is
            // the address used by the local Signal store. The backend's device
            // allocation behavior is documented as a known mapping gap.
            val deviceId = 1
            val previousAccount = preferences.accountId()
            if (previousAccount != null && previousAccount != accountId) {
                withContext(ioDispatcher) { devices.wipe() }
                preferences.clear()
            }
            val device = withContext(ioDispatcher) {
                devices.provision(accountId, deviceId, DEVICE_NAME)
            }
            val tokens = withContext(ioDispatcher) {
                auth.completeRegistration(ticket, device)
            }
            preferences.save(accountId, deviceId, tokens.deviceStatus)
            _state.value = AppState(
                phase = if (tokens.deviceStatus == "active") AppPhase.Home else AppPhase.Pending,
                notice = "Account and device registered.",
            )
            if (tokens.deviceStatus == "active") {
                syncPush()
                refreshDevices()
            }
        }
    }

    // ------------------------------------------------------------------
    // Login
    // ------------------------------------------------------------------

    fun signInWithPasskey() {
        runOperation {
            val options = withContext(ioDispatcher) { auth.beginPasskeyLogin() }
            val provider = requirePasskeys()
            val assertion = provider.get(options.optionsJson)
            val accountId = WebAuthnJson.accountIdFromAssertion(assertion)
            val result = withContext(ioDispatcher) {
                auth.completePasskeyLogin(options.flowId, assertion)
            }
            _state.value = _state.value.copy(
                login = LoginUiState(
                    step = LoginStep.Totp,
                    ticket = result.ticket,
                    accountId = accountId,
                    suggestedDeviceId = result.suggestedSignalDeviceId,
                ),
            )
        }
    }

    fun verifyLoginTotp(code: String) {
        val login = _state.value.login
        val ticket = login.ticket ?: return
        val accountId = login.accountId ?: return
        runOperation {
            val deviceId = login.suggestedDeviceId ?: preferences.suggestNewDeviceId()
            val previousAccount = preferences.accountId()
            if (previousAccount != null && previousAccount != accountId) {
                withContext(ioDispatcher) { devices.wipe() }
                preferences.clear()
            }
            val device = withContext(ioDispatcher) {
                devices.provision(accountId, deviceId, DEVICE_NAME)
            }
            val tokens = withContext(ioDispatcher) {
                auth.verifyLoginTotp(ticket, code.trim(), device)
            }
            preferences.save(accountId, deviceId, tokens.deviceStatus)
            _state.value = AppState(
                phase = if (tokens.deviceStatus == "active") AppPhase.Home else AppPhase.Pending,
                notice = "Signed in.",
            )
            if (tokens.deviceStatus == "active") {
                syncPush()
                refreshDevices()
            }
        }
    }

    fun checkApproval() {
        runOperation {
            val tokens = withContext(ioDispatcher) { auth.refresh() }
            preferences.updateStatus(tokens.deviceStatus)
            if (tokens.deviceStatus == "active") {
                _state.value = _state.value.copy(
                    phase = AppPhase.Home,
                    notice = "Device approved.",
                )
                syncPush()
                refreshDevices()
            } else {
                _state.value = _state.value.copy(notice = "Still waiting for approval.")
            }
        }
    }

    // ------------------------------------------------------------------
    // Recovery
    // ------------------------------------------------------------------

    fun startLostPasskey() {
        _state.value = _state.value.copy(
            recovery = RecoveryUiState(mode = RecoveryMode.LostPasskey),
        )
    }

    fun recoverLostPasskey(phone: String, totpCode: String, recoveryCode: String) {
        runOperation {
            val ticket = withContext(ioDispatcher) {
                auth.recoverPasskeyWithTotp(phone.trim(), totpCode.trim(), recoveryCode.trim())
            }
            enrollReplacementPasskey(ticket)
        }
    }

    fun beginLostPasskeySms() {
        _state.value = _state.value.copy(
            recovery = _state.value.recovery.copy(
                mode = RecoveryMode.LostPasskeySmsPhone,
                phone = null,
                smsChallengeId = null,
            ),
        )
    }

    fun startLostPasskeySms(phone: String, totpCode: String) {
        runOperation {
            val started = withContext(ioDispatcher) {
                auth.startRecoveryPasskeySms(phone.trim(), totpCode.trim())
            }
            _state.value = _state.value.copy(
                recovery = _state.value.recovery.copy(
                    mode = RecoveryMode.LostPasskeySmsCode,
                    phone = phone.trim(),
                    smsChallengeId = started.challengeId,
                ),
            )
        }
    }

    fun verifyLostPasskeySms(code: String) {
        val state = _state.value.recovery
        val phone = state.phone ?: return
        val challengeId = state.smsChallengeId ?: return
        runOperation {
            val ticket = withContext(ioDispatcher) {
                auth.verifyRecoveryPasskeySms(phone, challengeId, code.trim())
            }
            enrollReplacementPasskey(ticket)
        }
    }

    private suspend fun enrollReplacementPasskey(ticket: String) {
        val options = withContext(ioDispatcher) {
            auth.beginPasskeyRegistration(ticket)
        }
        val provider = requirePasskeys()
        val response = provider.create(options.optionsJson)
        withContext(ioDispatcher) {
            auth.completePasskeyRegistration(options.flowId, response)
        }
        _state.value = _state.value.copy(
            recovery = RecoveryUiState(
                mode = RecoveryMode.Done,
                completed = true,
            ),
            notice = "Replacement passkey enrolled. Sign in again.",
        )
    }

    fun beginLostTotpPasskey() {
        runOperation {
            val options = withContext(ioDispatcher) { auth.beginPasskeyLogin() }
            val provider = requirePasskeys()
            val assertion = provider.get(options.optionsJson)
            val accountId = WebAuthnJson.accountIdFromAssertion(assertion)
            val result = withContext(ioDispatcher) {
                auth.completePasskeyLogin(options.flowId, assertion)
            }
            _state.value = _state.value.copy(
                recovery = _state.value.recovery.copy(
                    mode = RecoveryMode.LostTotpCode,
                    loginTicket = result.ticket,
                    accountId = accountId,
                ),
            )
        }
    }

    fun recoverLostTotp(recoveryCode: String) {
        val loginTicket = _state.value.recovery.loginTicket ?: return
        val accountId = _state.value.recovery.accountId ?: return
        runOperation {
            val ticket = withContext(ioDispatcher) {
                auth.recoverTotpWithPasskey(loginTicket, recoveryCode.trim())
            }
            enrollRecoveryTotp(ticket, accountId)
        }
    }

    fun beginLostTotpSmsPhone() {
        _state.value = _state.value.copy(
            recovery = _state.value.recovery.copy(
                mode = RecoveryMode.LostTotpSmsPhone,
                smsChallengeId = null,
            ),
        )
    }

    fun showLostTotpCode() {
        _state.value = _state.value.copy(
            recovery = _state.value.recovery.copy(
                mode = RecoveryMode.LostTotpCode,
                smsChallengeId = null,
            ),
        )
    }

    fun startLostTotpSms(phone: String) {
        val loginTicket = _state.value.recovery.loginTicket ?: return
        val accountId = _state.value.recovery.accountId ?: return
        runOperation {
            val started = withContext(ioDispatcher) {
                auth.startRecoverySms(loginTicket, phone.trim())
            }
            _state.value = _state.value.copy(
                recovery = _state.value.recovery.copy(
                    mode = RecoveryMode.LostTotpSmsCode,
                    accountId = accountId,
                    phone = phone.trim(),
                    smsChallengeId = started.challengeId,
                ),
            )
        }
    }

    fun verifyLostTotpSms(code: String) {
        val state = _state.value.recovery
        val loginTicket = state.loginTicket ?: return
        val accountId = state.accountId ?: return
        val phone = state.phone ?: return
        val challengeId = state.smsChallengeId ?: return
        runOperation {
            val ticket = withContext(ioDispatcher) {
                auth.verifyRecoverySms(loginTicket, phone, challengeId, code.trim())
            }
            enrollRecoveryTotp(ticket, accountId)
        }
    }

    private suspend fun enrollRecoveryTotp(ticket: String, accountId: String) {
        val secret = TotpGenerator.generateSecret()
        withContext(ioDispatcher) { auth.enrollTotp(ticket, secret) }
        _state.value = _state.value.copy(
            recovery = _state.value.recovery.copy(
                mode = RecoveryMode.LostTotpTotp,
                recoveryTicket = ticket,
                totpSecret = secret,
                totpUri = otpAuthUri(accountId, secret),
                smsChallengeId = null,
            ),
        )
    }

    fun confirmLostTotp(code: String) {
        val ticket = _state.value.recovery.recoveryTicket ?: return
        runOperation {
            withContext(ioDispatcher) { auth.confirmTotp(ticket, code.trim()) }
            _state.value = _state.value.copy(
                recovery = RecoveryUiState(mode = RecoveryMode.Done, completed = true),
                notice = "New authenticator enrolled. Sign in again.",
            )
        }
    }

    fun resetRecovery() {
        _state.value = _state.value.copy(recovery = RecoveryUiState())
    }

    fun startFullRecovery(phone: String, code1: String, code2: String) {
        val normalizedPhone = phone.trim()
        val codes = listOf(code1.trim(), code2.trim())
        if (normalizedPhone.isEmpty() || codes.any { it.isEmpty() }) {
            _state.value = _state.value.copy(error = "Phone and two recovery codes are required.")
            return
        }
        runOperation {
            val start = withContext(ioDispatcher) {
                auth.startRecovery(normalizedPhone, codes)
            }
            recoveryStore.save(
                PendingRecoveryRequest(
                    requestId = start.requestId,
                    claimSecret = start.claimSecret,
                    notBefore = start.notBefore.toString(),
                ),
            )
            _state.value = _state.value.copy(
                recovery = RecoveryUiState(
                    mode = RecoveryMode.FullRecoveryWaiting,
                    phone = normalizedPhone,
                    requestId = start.requestId,
                    claimSecret = start.claimSecret,
                    notBefore = start.notBefore.toString(),
                ),
            )
        }
    }

    fun claimFullRecovery() {
        val recovery = _state.value.recovery
        val requestId = recovery.requestId ?: return
        val claimSecret = recovery.claimSecret ?: return
        runOperation {
            val ticket = withContext(ioDispatcher) {
                auth.claimRecovery(requestId, claimSecret)
            }
            runCatching { recoveryStore.clear() }
            runCatching { devices.wipe() }
            preferences.clear()
            clearSensitive()
            _state.value = AppState(
                phase = AppPhase.Register,
                register = RegisterUiState(
                    step = RegisterStep.Passkey,
                    ticket = ticket,
                    phone = recovery.phone ?: "",
                ),
            )
        }
    }

    // ------------------------------------------------------------------
    // Device management and step-up
    // ------------------------------------------------------------------

    fun refreshDevices() {
        if (_state.value.phase != AppPhase.Home) return
        runOperation {
            val list = withContext(ioDispatcher) { auth.listDevices() }
            val passkeys = withContext(ioDispatcher) { auth.listPasskeys() }
            val recoveryRequests = withContext(ioDispatcher) { auth.listRecoveryRequests() }
            list.firstOrNull { it.current }?.let { current ->
                preferences.saveDeviceIdentity(current.id, current.routingId)
            }
            _state.value = _state.value.copy(
                home = HomeUiState(
                    devices = list,
                    passkeys = passkeys,
                    recoveryRequests = recoveryRequests,
                ),
            )
        }
    }

    fun renameDevice(deviceId: String, name: String) {
        val trimmed = name.trim()
        if (trimmed.isEmpty() || trimmed.length > 64) {
            _state.value = _state.value.copy(error = "Device name must be 1..64 characters.")
            return
        }
        runOperation {
            withContext(ioDispatcher) { auth.renameDevice(deviceId, trimmed) }
            val list = withContext(ioDispatcher) { auth.listDevices() }
            _state.value = _state.value.copy(
                home = _state.value.home.copy(devices = list),
                notice = "Device renamed.",
            )
        }
    }

    fun cancelRecovery(requestId: String) {
        runOperation {
            withContext(ioDispatcher) { auth.cancelRecovery(requestId) }
            val requests = withContext(ioDispatcher) { auth.listRecoveryRequests() }
            _state.value = _state.value.copy(
                home = _state.value.home.copy(recoveryRequests = requests),
                notice = "Recovery request cancelled.",
            )
        }
    }

    fun renamePasskey(id: String, label: String) {
        val trimmed = label.trim()
        if (trimmed.isEmpty() || trimmed.length > 64) {
            _state.value = _state.value.copy(error = "Passkey label must be 1..64 characters.")
            return
        }
        runOperation {
            withContext(ioDispatcher) { auth.renamePasskey(id, trimmed) }
            val list = withContext(ioDispatcher) { auth.listPasskeys() }
            _state.value = _state.value.copy(
                home = _state.value.home.copy(passkeys = list),
                notice = "Passkey renamed.",
            )
        }
    }

    fun startStepUp(action: String, targetDeviceId: String?) {
        runOperation {
            val options = withContext(ioDispatcher) { auth.beginStepUp(action) }
            val provider = requirePasskeys()
            val assertion = provider.get(options.optionsJson)
            _state.value = _state.value.copy(
                stepUp = StepUpPrompt(
                    action = action,
                    targetDeviceId = targetDeviceId,
                    flowId = options.flowId,
                    assertionJson = assertion,
                ),
            )
        }
    }

    fun confirmStepUp(totpCode: String) {
        val prompt = _state.value.stepUp ?: return
        runOperation {
            val token = withContext(ioDispatcher) {
                auth.verifyStepUp(prompt.flowId, prompt.assertionJson, totpCode.trim())
            }.stepUpToken
            var rotatedCodes: List<String>? = null
            var totpResetPrompt: TotpResetPrompt? = null
            var passkeyAdded = false
            var passkeyRemoved = false
            when (prompt.action) {
                "device.approve" -> {
                    val target = prompt.targetDeviceId ?: throw IllegalStateException("target required")
                    withContext(ioDispatcher) { auth.approveDevice(target, token) }
                }
                "device.revoke" -> {
                    val target = prompt.targetDeviceId ?: throw IllegalStateException("target required")
                    withContext(ioDispatcher) { auth.revokeDevice(target, token) }
                }
                "device.revoke_all" -> {
                    withContext(ioDispatcher) { auth.revokeAllDevices(token, true) }
                }
                "recovery.rotate" -> {
                    val generated = withContext(defaultDispatcher) { RecoveryCodes.generate() }
                    withContext(ioDispatcher) { auth.rotateRecoveryCodes(generated.hashes, token) }
                    rotatedCodes = generated.codes
                }
                "totp.reset" -> {
                    val secret = TotpGenerator.generateSecret()
                    totpResetPrompt = TotpResetPrompt(
                        secret = secret,
                        uri = totpResetUri(secret),
                        stepUpToken = token,
                    )
                }
                "passkey.add" -> {
                    val options = withContext(ioDispatcher) { auth.beginAddPasskey(token) }
                    val response = requirePasskeys().create(options.optionsJson)
                    withContext(ioDispatcher) {
                        auth.completeAddPasskey(options.flowId, response)
                    }
                    passkeyAdded = true
                }
                "passkey.remove" -> {
                    val target = prompt.targetDeviceId ?: throw IllegalStateException("target required")
                    withContext(ioDispatcher) { auth.removePasskey(target, token) }
                    passkeyRemoved = true
                }
                "account.delete" -> {
                    withContext(ioDispatcher) { auth.deleteAccount(token) }
                    signOutLocally()
                    return@runOperation
                }
                else -> throw IllegalStateException("unsupported step-up action")
            }
            _state.value = _state.value.copy(
                stepUp = null,
                notice = when {
                    rotatedCodes != null -> "Recovery codes rotated. Store the new codes now."
                    totpResetPrompt != null -> "Enter a code from the new authenticator."
                    passkeyAdded -> "Backup passkey added."
                    passkeyRemoved -> "Passkey removed."
                    else -> "Device state updated."
                },
                rotatedRecoveryCodes = rotatedCodes ?: _state.value.rotatedRecoveryCodes,
                totpReset = totpResetPrompt ?: _state.value.totpReset,
            )
            val devices = withContext(ioDispatcher) { auth.listDevices() }
            val passkeys = withContext(ioDispatcher) { auth.listPasskeys() }
            val recoveryRequests = withContext(ioDispatcher) { auth.listRecoveryRequests() }
            _state.value = _state.value.copy(
                home = HomeUiState(
                    devices = devices,
                    passkeys = passkeys,
                    recoveryRequests = recoveryRequests,
                ),
            )
        }
    }

    fun cancelStepUp() {
        _state.value = _state.value.copy(stepUp = null)
    }

    fun confirmTotpReset(code: String) {
        val prompt = _state.value.totpReset ?: return
        val normalized = code.trim()
        if (normalized.length != 6) {
            _state.value = _state.value.copy(error = "Enter the 6-digit code from the new authenticator.")
            return
        }
        runOperation {
            withContext(ioDispatcher) {
                auth.resetTotp(prompt.secret, normalized, prompt.stepUpToken)
            }
            _state.value = _state.value.copy(
                totpReset = null,
                notice = "Authenticator reset. Add the new secret to your authenticator app.",
            )
        }
    }

    fun cancelTotpReset() {
        _state.value = _state.value.copy(totpReset = null)
    }

    fun dismissRotatedRecoveryCodes() {
        _state.value = _state.value.copy(rotatedRecoveryCodes = emptyList())
    }

    fun logout() {
        viewModelScope.launch {
            _state.value = _state.value.copy(busy = true, error = null)
            val active = _state.value.phase == AppPhase.Home
            if (active) {
                try {
                    withContext(ioDispatcher) {
                        runCatching { push.unregister() }
                        auth.logout()
                    }
                } catch (_: Exception) {
                    // Local credentials are still destroyed; the refresh token
                    // expires server-side. Report nothing that contains a token.
                }
            }
            signOutLocally()
        }
    }

    private suspend fun signOutLocally() {
        withContext(ioDispatcher) {
            runCatching { credentials.clear() }
            runCatching { devices.wipe() }
        }
        preferences.clear()
        clearSensitive()
        _state.value = AppState(phase = AppPhase.Welcome)
    }

    fun dismissError() {
        _state.value = _state.value.copy(error = null)
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private fun runOperation(block: suspend () -> Unit) {
        if (_state.value.busy) return
        viewModelScope.launch {
            _state.value = _state.value.copy(busy = true, error = null, notice = null)
            try {
                block()
                _state.value = _state.value.copy(busy = false)
            } catch (error: Exception) {
                _state.value = _state.value.copy(
                    busy = false,
                    error = mapError(error),
                )
            }
        }
    }

    private suspend fun syncPush() {
        withContext(ioDispatcher) {
            runCatching { push.syncIfActive() }
        }
    }

    private fun requirePasskeys(): PasskeyProvider =
        passkeys ?: throw PasskeyException("Passkey provider is not attached")

    private fun clearSensitive() {
        _state.value = _state.value.copy(
            register = RegisterUiState(),
            login = LoginUiState(),
            recovery = RecoveryUiState(),
            stepUp = null,
        )
    }

    private fun mapError(error: Throwable): String = when (error) {
        is AuthApiException -> when (error.code) {
            401 -> "The session is no longer valid. Sign in again."
            409 -> "This signal device id is already registered. Revoke a stale device or use a fresh app installation."
            429 -> "Too many attempts. Wait and try again."
            else -> error.error ?: "Auth server rejected the request (${error.code})."
        }
        is PasskeyException -> error.message ?: "Passkey operation failed or was cancelled."
        is HardwareKeyUnavailableException ->
            "Hardware-backed Keystore is required but unavailable."
        is AuthProtocolException -> "Unexpected auth server response."
        is IllegalArgumentException -> error.message ?: "Invalid input."
        is java.io.IOException -> "Cannot reach the auth server. Check connectivity and the configured pins."
        else -> "Something went wrong."
    }

    private fun totpResetUri(secret: String): String =
        "otpauth://totp/Tessera" +
            "?secret=$secret&issuer=Tessera&algorithm=SHA1&digits=6&period=30"

    private fun otpAuthUri(accountId: String, secret: String): String =
        "otpauth://totp/Tessera:$accountId" +
            "?secret=$secret&issuer=Tessera&algorithm=SHA1&digits=6&period=30"

    private companion object {
        const val DEVICE_NAME = "Tessera Android"
    }
}
