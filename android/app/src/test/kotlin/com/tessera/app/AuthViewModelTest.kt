package com.tessera.app

import com.tessera.core.auth.AuthTokenStore
import com.tessera.core.auth.AuthTokens
import com.tessera.core.auth.DeviceRegistrationInput
import com.tessera.core.auth.DeviceView
import com.tessera.core.auth.PasskeyLoginResult
import com.tessera.core.auth.PasskeyOptions
import com.tessera.core.auth.PasskeyRegistrationComplete
import com.tessera.core.auth.PasskeyView
import com.tessera.core.auth.PendingRecoveryRequest
import com.tessera.core.auth.RecoveryRequest
import com.tessera.core.auth.RecoveryRequestStore
import com.tessera.core.auth.RecoveryStart
import com.tessera.core.auth.SmsStart
import com.tessera.core.auth.SmsVerify
import com.tessera.core.auth.StepUpToken
import com.tessera.core.auth.StoredTokens
import com.tessera.core.auth.TotpEnrollment
import com.tessera.core.storage.HardwareKeyUnavailableException
import java.nio.ByteBuffer
import java.time.Instant
import java.util.Base64
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class AuthViewModelTest {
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
    fun initializeWithoutTokensShowsWelcome() = runTest(dispatcher.scheduler) {
        val viewModel = viewModel(
            tokens = null,
            preferences = FakePreferences(),
        )
        viewModel.initialize()
        advanceUntilIdle()
        assertEquals(AppPhase.Welcome, viewModel.state.value.phase)
    }

    @Test
    fun initializeWithActiveSessionOpensCoreAndLoadsDevices() = runTest(dispatcher.scheduler) {
        val devices = FakeDevices()
        val auth = FakeAuthGateway()
        val push = FakePushRegistrar()
        auth.devices = listOf(device("current", current = true))
        val viewModel = viewModel(
            tokens = StoredTokens("access", "refresh", Instant.now().plusSeconds(600).epochSecond),
            preferences = FakePreferences().apply { save("account-1", 1, "active") },
            devices = devices,
            auth = auth,
            push = push,
        )
        viewModel.initialize()
        advanceUntilIdle()
        assertEquals(AppPhase.Home, viewModel.state.value.phase)
        assertEquals("account-1", devices.openedAccount)
        assertEquals(listOf("current"), auth.listedDevices)
        assertEquals(listOf("current"), viewModel.state.value.home.devices.map { it.id })
        assertEquals(1, push.synced)
    }

    @Test
    fun logoutUnregistersPushAndReturnsToWelcome() = runTest(dispatcher.scheduler) {
        val push = FakePushRegistrar()
        val viewModel = viewModel(
            tokens = StoredTokens("access", "refresh", Instant.now().plusSeconds(600).epochSecond),
            preferences = FakePreferences().apply { save("account-1", 1, "active") },
            push = push,
        )
        viewModel.initialize()
        advanceUntilIdle()
        viewModel.logout()
        advanceUntilIdle()

        assertEquals(1, push.unregistered)
        assertEquals(AppPhase.Welcome, viewModel.state.value.phase)
    }

    @Test
    fun passkeyLoginKeepsTheServerSuggestedDeviceId() = runTest(dispatcher.scheduler) {
        val accountId = UUID.randomUUID().toString()
        val userHandle = Base64.getUrlEncoder().withoutPadding().encodeToString(
            ByteBuffer.allocate(16)
                .putLong(UUID.fromString(accountId).mostSignificantBits)
                .putLong(UUID.fromString(accountId).leastSignificantBits)
                .array(),
        )
        val auth = FakeAuthGateway().apply {
            loginOptions = PasskeyOptions("flow-login", "{}")
            loginResult = PasskeyLoginResult("ticket-login", 7)
        }
        val viewModel = viewModel(
            tokens = null,
            preferences = FakePreferences(),
            auth = auth,
        )
        viewModel.setPasskeyProvider(
            FakePasskeyProvider("""{"response":{"userHandle":"$userHandle"}}"""),
        )
        viewModel.signInWithPasskey()
        advanceUntilIdle()
        val login = viewModel.state.value.login
        assertEquals("ticket-login", login.ticket)
        assertEquals(accountId, login.accountId)
        assertEquals(7, login.suggestedDeviceId)
    }

    @Test
    fun lostTotpSmsFallbackUsesPasskeyTicketAndOnlyIssuesRecoveryState() =
        runTest(dispatcher.scheduler) {
            val accountId = UUID.randomUUID().toString()
            val userHandle = Base64.getUrlEncoder().withoutPadding().encodeToString(
                ByteBuffer.allocate(16)
                    .putLong(UUID.fromString(accountId).mostSignificantBits)
                    .putLong(UUID.fromString(accountId).leastSignificantBits)
                    .array(),
            )
            val auth = FakeAuthGateway().apply {
                loginOptions = PasskeyOptions("flow-login", "{}")
                loginResult = PasskeyLoginResult("ticket-login", 7)
                smsStart = SmsStart("challenge-1", 300)
                recoverySmsTicket = "recovery-ticket-1"
                totpEnrollment = TotpEnrollment(confirmed = false)
            }
            val viewModel = viewModel(
                tokens = null,
                preferences = FakePreferences(),
                auth = auth,
            )
            viewModel.setPasskeyProvider(
                FakePasskeyProvider("""{"response":{"userHandle":"$userHandle"}}"""),
            )

            viewModel.beginLostTotpPasskey()
            advanceUntilIdle()
            assertEquals("ticket-login", viewModel.state.value.recovery.loginTicket)
            viewModel.beginLostTotpSmsPhone()
            assertEquals(RecoveryMode.LostTotpSmsPhone, viewModel.state.value.recovery.mode)
            viewModel.startLostTotpSms("+14155550100")
            advanceUntilIdle()
            assertEquals(RecoveryMode.LostTotpSmsCode, viewModel.state.value.recovery.mode)
            assertEquals("challenge-1", viewModel.state.value.recovery.smsChallengeId)
            viewModel.verifyLostTotpSms("123456")
            advanceUntilIdle()
            val recovery = viewModel.state.value.recovery
            assertEquals(RecoveryMode.LostTotpTotp, recovery.mode)
            assertEquals("recovery-ticket-1", recovery.recoveryTicket)
            assertTrue(recovery.totpSecret?.isNotBlank() == true)
            assertTrue(recovery.totpUri?.isNotBlank() == true)
        }

    @Test
    fun lostPasskeySmsFallbackRequiresTotpThenReplacesPasskey() = runTest(dispatcher.scheduler) {
        val auth = FakeAuthGateway().apply {
            smsStart = SmsStart("challenge-2", 300)
            recoverySmsTicket = "passkey-recovery-ticket"
            registrationOptions = PasskeyOptions("reg-flow", "{}")
            registrationComplete = PasskeyRegistrationComplete("credential-2", true)
        }
        val viewModel = viewModel(
            tokens = null,
            preferences = FakePreferences(),
            auth = auth,
        )
        viewModel.setPasskeyProvider(FakePasskeyProvider("{}"))

        viewModel.beginLostPasskeySms()
        assertEquals(RecoveryMode.LostPasskeySmsPhone, viewModel.state.value.recovery.mode)
        viewModel.startLostPasskeySms("+14155550100", "123456")
        advanceUntilIdle()
        assertEquals(RecoveryMode.LostPasskeySmsCode, viewModel.state.value.recovery.mode)
        assertEquals("challenge-2", viewModel.state.value.recovery.smsChallengeId)
        viewModel.verifyLostPasskeySms("654321")
        advanceUntilIdle()
        assertEquals(RecoveryMode.Done, viewModel.state.value.recovery.mode)
        assertTrue(viewModel.state.value.recovery.completed)
    }

    @Test
    fun initializeFailsClosedWhenHardwareKeystoreIsUnavailable() = runTest(dispatcher.scheduler) {
        val viewModel = viewModel(
            tokens = StoredTokens("access", "refresh", Instant.now().plusSeconds(600).epochSecond),
            preferences = FakePreferences().apply { save("account-1", 1, "active") },
            devices = FakeDevices(failHardware = true),
        )
        viewModel.initialize()
        advanceUntilIdle()
        assertEquals(AppPhase.Fatal, viewModel.state.value.phase)
        assertTrue(viewModel.state.value.fatal.orEmpty().contains("Hardware", ignoreCase = true))
    }

    @Test
    fun fullRecoveryStartsPersistsAndClaimMovesToRegistration() = runTest(dispatcher.scheduler) {
        val auth = FakeAuthGateway().apply {
            startRecoveryResult = RecoveryStart(
                requestId = "request-1",
                claimSecret = "claim-1",
                notBefore = Instant.parse("2027-01-03T00:00:00Z"),
                expiresAt = Instant.parse("2027-01-10T00:00:00Z"),
            )
        }
        val store = FakeRecoveryStore()
        val devices = FakeDevices()
        val viewModel = viewModel(
            tokens = null,
            preferences = FakePreferences(),
            devices = devices,
            auth = auth,
            recoveryStore = store,
        )
        viewModel.initialize()
        advanceUntilIdle()
        viewModel.showRecovery()
        viewModel.beginFullRecovery()
        viewModel.startFullRecovery("+15555550100", "code-one", "code-two")
        advanceUntilIdle()

        assertEquals(RecoveryMode.FullRecoveryWaiting, viewModel.state.value.recovery.mode)
        assertEquals("request-1", viewModel.state.value.recovery.requestId)
        assertEquals(1, store.saved)
        assertEquals(1, auth.startRecoveryCalls)

        viewModel.claimFullRecovery()
        advanceUntilIdle()

        assertEquals(AppPhase.Register, viewModel.state.value.phase)
        assertEquals(RegisterStep.Passkey, viewModel.state.value.register.step)
        assertEquals("ticket-1", viewModel.state.value.register.ticket)
        assertTrue(devices.wiped)
        assertEquals(1, store.cleared)
        assertEquals(1, auth.claimRecoveryCalls)
    }

    @Test
    fun rotatesRecoveryCodesOnlyAfterStepUpAndShowsNewCodes() = runTest(dispatcher.scheduler) {
        val auth = FakeAuthGateway().apply {
            devices = listOf(device("current", current = true))
        }
        val viewModel = viewModel(
            tokens = StoredTokens(
                "access",
                "refresh",
                Instant.now().plusSeconds(600).epochSecond,
            ),
            preferences = FakePreferences().apply { save("account-1", 1, "active") },
            auth = auth,
        )
        viewModel.setPasskeyProvider(FakePasskeyProvider("{}"))
        viewModel.initialize()
        advanceUntilIdle()
        assertEquals(AppPhase.Home, viewModel.state.value.phase)

        viewModel.startStepUp("recovery.rotate", null)
        advanceUntilIdle()
        assertEquals("recovery.rotate", viewModel.state.value.stepUp?.action)

        viewModel.confirmStepUp("123456")
        advanceUntilIdle()

        assertEquals(10, viewModel.state.value.rotatedRecoveryCodes.size)
        assertEquals(1, auth.rotateRecoveryCalls)
        assertEquals(10, auth.rotatedHashes?.size)
        assertEquals(10, auth.rotatedHashes?.toSet()?.size)
        assertEquals(null, viewModel.state.value.stepUp)
    }

    @Test
    fun resetsTotpOnlyAfterStepUpAndPromptsForNewCode() = runTest(dispatcher.scheduler) {
        val auth = FakeAuthGateway().apply {
            devices = listOf(device("current", current = true))
        }
        val viewModel = viewModel(
            tokens = StoredTokens(
                "access",
                "refresh",
                Instant.now().plusSeconds(600).epochSecond,
            ),
            preferences = FakePreferences().apply { save("account-1", 1, "active") },
            auth = auth,
        )
        viewModel.setPasskeyProvider(FakePasskeyProvider("{}"))
        viewModel.initialize()
        advanceUntilIdle()

        viewModel.startStepUp("totp.reset", null)
        advanceUntilIdle()
        assertEquals("totp.reset", viewModel.state.value.stepUp?.action)

        viewModel.confirmStepUp("123456")
        advanceUntilIdle()
        val prompt = viewModel.state.value.totpReset
        assertTrue(prompt != null)
        assertTrue(prompt!!.secret.isNotEmpty())
        assertTrue(prompt.uri.startsWith("otpauth://totp/Tessera"))
        assertEquals(0, auth.resetTotpCalls)

        viewModel.confirmTotpReset("654321")
        advanceUntilIdle()
        assertEquals(1, auth.resetTotpCalls)
        assertEquals(prompt.secret, auth.resetTotpSecret)
        assertEquals("654321", auth.resetTotpCode)
        assertEquals("step-up-token", auth.resetTotpToken)
        assertTrue(viewModel.state.value.totpReset == null)
        assertTrue(viewModel.state.value.notice.orEmpty().contains("Authenticator reset"))
    }

    @Test
    fun renameDeviceUpdatesTheDeviceList() = runTest(dispatcher.scheduler) {
        val auth = FakeAuthGateway().apply {
            devices = listOf(device("current", current = true))
        }
        val viewModel = viewModel(
            tokens = StoredTokens(
                "access",
                "refresh",
                Instant.now().plusSeconds(600).epochSecond,
            ),
            preferences = FakePreferences().apply { save("account-1", 1, "active") },
            auth = auth,
        )
        viewModel.initialize()
        advanceUntilIdle()

        viewModel.renameDevice("current", "  My phone  ")
        advanceUntilIdle()

        assertEquals("My phone", viewModel.state.value.home.devices.single().deviceName)
        assertEquals("Device renamed.", viewModel.state.value.notice)
    }

    @Test
    fun addsBackupPasskeyAfterStepUp() = runTest(dispatcher.scheduler) {
        val auth = FakeAuthGateway().apply {
            devices = listOf(device("current", current = true))
        }
        val viewModel = viewModel(
            tokens = StoredTokens(
                "access",
                "refresh",
                Instant.now().plusSeconds(600).epochSecond,
            ),
            preferences = FakePreferences().apply { save("account-1", 1, "active") },
            auth = auth,
        )
        viewModel.setPasskeyProvider(FakePasskeyProvider("{}"))
        viewModel.initialize()
        advanceUntilIdle()

        viewModel.startStepUp("passkey.add", null)
        advanceUntilIdle()
        assertEquals("passkey.add", viewModel.state.value.stepUp?.action)

        viewModel.confirmStepUp("123456")
        advanceUntilIdle()

        assertEquals(1, auth.addPasskeyCalls)
        assertEquals(1, auth.completeAddPasskeyCalls)
        assertTrue(viewModel.state.value.stepUp == null)
        assertEquals("Backup passkey added.", viewModel.state.value.notice)
    }

    @Test
    fun removesPasskeyAfterStepUp() = runTest(dispatcher.scheduler) {
        val auth = FakeAuthGateway().apply {
            devices = listOf(device("current", current = true))
            passkeys = listOf(
                PasskeyView("passkey-1", Instant.now(), null, false, "singleDevice", listOf("internal")),
                PasskeyView("passkey-2", Instant.now(), Instant.now(), true, "multiDevice", listOf("internal")),
            )
        }
        val viewModel = viewModel(
            tokens = StoredTokens(
                "access",
                "refresh",
                Instant.now().plusSeconds(600).epochSecond,
            ),
            preferences = FakePreferences().apply { save("account-1", 1, "active") },
            auth = auth,
        )
        viewModel.setPasskeyProvider(FakePasskeyProvider("{}"))
        viewModel.initialize()
        advanceUntilIdle()
        assertEquals(2, viewModel.state.value.home.passkeys.size)

        viewModel.startStepUp("passkey.remove", "passkey-2")
        advanceUntilIdle()
        viewModel.confirmStepUp("123456")
        advanceUntilIdle()

        assertEquals(listOf("passkey-2"), auth.removedPasskeys)
        assertEquals(listOf("passkey-1"), viewModel.state.value.home.passkeys.map { it.id })
        assertEquals("Passkey removed.", viewModel.state.value.notice)
    }

    @Test
    fun renamesPasskey() = runTest(dispatcher.scheduler) {
        val auth = FakeAuthGateway().apply {
            devices = listOf(device("current", current = true))
            passkeys = listOf(
                PasskeyView("passkey-1", Instant.now(), null, false, "singleDevice", listOf("internal")),
            )
        }
        val viewModel = viewModel(
            tokens = StoredTokens(
                "access",
                "refresh",
                Instant.now().plusSeconds(600).epochSecond,
            ),
            preferences = FakePreferences().apply { save("account-1", 1, "active") },
            auth = auth,
        )
        viewModel.initialize()
        advanceUntilIdle()

        viewModel.renamePasskey("passkey-1", "  Phone  ")
        advanceUntilIdle()

        assertEquals(
            "Phone",
            viewModel.state.value.home.passkeys.single().label,
        )
        assertEquals("Passkey renamed.", viewModel.state.value.notice)
    }

    @Test
    fun cancelsPendingRecoveryRequest() = runTest(dispatcher.scheduler) {
        val now = Instant.now()
        val auth = FakeAuthGateway().apply {
            devices = listOf(device("current", current = true))
            recoveryRequests = listOf(
                RecoveryRequest(
                    requestId = "request-1",
                    requestedAt = now,
                    notBefore = now.plusSeconds(72 * 60 * 60),
                    expiresAt = now.plusSeconds(7 * 24 * 60 * 60),
                ),
            )
        }
        val viewModel = viewModel(
            tokens = StoredTokens(
                "access",
                "refresh",
                Instant.now().plusSeconds(600).epochSecond,
            ),
            preferences = FakePreferences().apply { save("account-1", 1, "active") },
            auth = auth,
        )
        viewModel.initialize()
        advanceUntilIdle()
        assertEquals(1, viewModel.state.value.home.recoveryRequests.size)

        viewModel.cancelRecovery("request-1")
        advanceUntilIdle()

        assertEquals(listOf("request-1"), auth.cancelledRecoveries)
        assertTrue(viewModel.state.value.home.recoveryRequests.isEmpty())
        assertEquals("Recovery request cancelled.", viewModel.state.value.notice)
    }

    private fun viewModel(
        tokens: StoredTokens?,
        preferences: FakePreferences,
        devices: FakeDevices = FakeDevices(),
        auth: FakeAuthGateway = FakeAuthGateway(),
        push: FakePushRegistrar = FakePushRegistrar(),
        recoveryStore: FakeRecoveryStore = FakeRecoveryStore(),
    ): AuthViewModel = AuthViewModel(
        auth = auth,
        credentials = FakeTokenStore(tokens),
        devices = devices,
        preferences = preferences,
        recoveryStore = recoveryStore,
        push = push,
        ioDispatcher = dispatcher,
        defaultDispatcher = dispatcher,
    )

    private fun device(id: String, current: Boolean): DeviceView = DeviceView(
        id = id,
        routingId = "routing-$id",
        signalDeviceId = 1,
        platform = "android",
        status = "active",
        deviceName = id,
        createdAt = Instant.now(),
        trustedAt = Instant.now(),
        lastSeenAt = null,
        current = current,
    )
}

private class FakeTokenStore(private var tokens: StoredTokens?) : AuthTokenStore {
    override fun save(tokens: StoredTokens) {
        this.tokens = tokens
    }

    override fun load(): StoredTokens? = tokens

    override fun clear() {
        tokens = null
    }
}

private class FakePreferences : SessionPreferences {
    private var account: String? = null
    private var device: Int = 0
    private var status: String? = null
    private var uuid: String? = null
    private var routing: String? = null
    private var prekeyRefresh: Long? = null

    override fun accountId(): String? = account
    override fun deviceId(): Int = device
    override fun deviceStatus(): String? = status
    override fun deviceUuid(): String? = uuid
    override fun routingId(): String? = routing
    override fun prekeyRefreshAt(): Long? = prekeyRefresh
    override fun savePrekeyRefreshAt(epochMillis: Long) {
        prekeyRefresh = epochMillis
    }
    override fun save(accountId: String, deviceId: Int, status: String) {
        account = accountId
        device = deviceId
        this.status = status
        uuid = null
        routing = null
        prekeyRefresh = null
    }

    override fun saveDeviceIdentity(deviceUuid: String, routingId: String) {
        uuid = deviceUuid
        routing = routingId
    }

    override fun updateStatus(status: String) {
        this.status = status
    }

    override fun clear() {
        account = null
        device = 0
        status = null
        uuid = null
        routing = null
        prekeyRefresh = null
    }

    override fun suggestNewDeviceId(): Int = 2
}

private class FakeDevices(private val failHardware: Boolean = false) : DeviceProvisioner {
    var openedAccount: String? = null

    override suspend fun ensureOpen(accountId: String, deviceId: Int) {
        if (failHardware) throw HardwareKeyUnavailableException("no hardware key")
        openedAccount = accountId
    }

    override suspend fun provision(
        accountId: String,
        deviceId: Int,
        deviceName: String,
    ): DeviceRegistrationInput = error("not used in initialize test")

    override fun currentCore(): com.tessera.core.TesseraCore? = null
    var wiped = false

    override fun wipe() {
        wiped = true
    }
    override fun close() {}
}

private class FakeAuthGateway : AuthGateway {
    var devices: List<DeviceView> = emptyList()
    var listedDevices: List<String> = emptyList()
    var loginOptions: PasskeyOptions? = null
    var loginResult: PasskeyLoginResult? = null
    var smsStart: SmsStart? = null
    var recoverySmsTicket: String? = null
    var totpEnrollment: TotpEnrollment? = null
    var registrationOptions: PasskeyOptions? = null
    var registrationComplete: PasskeyRegistrationComplete? = null
    var addPasskeyOptions: PasskeyOptions = PasskeyOptions("add-passkey-flow", "{}")
    var addPasskeyComplete = PasskeyRegistrationComplete("backup-credential", true)
    var addPasskeyCalls = 0
    var completeAddPasskeyCalls = 0
    var passkeys: List<PasskeyView> = emptyList()
    var removedPasskeys: List<String> = emptyList()
    var startRecoveryResult: RecoveryStart? = null
    var claimRecoveryTicket: String = "ticket-1"
    var startRecoveryCalls = 0
    var claimRecoveryCalls = 0
    var stepUpOptions: PasskeyOptions = PasskeyOptions("step-up-flow", "{}")
    var stepUpToken: StepUpToken = StepUpToken(
        stepUpToken = "step-up-token",
        expiresAt = Instant.parse("2027-01-01T00:00:00Z"),
    )
    var rotateRecoveryCalls = 0
    var rotatedHashes: List<String>? = null

    override suspend fun listDevices(): List<DeviceView> {
        listedDevices = devices.map { it.id }
        return devices
    }

    override suspend fun startSms(phone: String): SmsStart = error("unused")
    override suspend fun verifySms(challengeId: String, code: String): SmsVerify = error("unused")
    override suspend fun beginPasskeyRegistration(ticket: String): PasskeyOptions =
        registrationOptions ?: error("unused")
    override suspend fun completePasskeyRegistration(
        flowId: String,
        responseJson: String,
    ): PasskeyRegistrationComplete = registrationComplete ?: error("unused")

    override suspend fun enrollTotp(
        ticket: String,
        secretBase32: String,
    ): TotpEnrollment = totpEnrollment ?: error("unused")
    override suspend fun confirmTotp(ticket: String, code: String): TotpEnrollment = error("unused")
    override suspend fun storeRecoveryCodes(ticket: String, hashes: List<String>): Int = error("unused")
    override suspend fun rotateRecoveryCodes(hashes: List<String>, stepUpToken: String): Int {
        rotateRecoveryCalls += 1
        rotatedHashes = hashes
        return hashes.size
    }

    var resetTotpCalls = 0
    var resetTotpSecret: String? = null
    var resetTotpCode: String? = null
    var resetTotpToken: String? = null
    override suspend fun renameDevice(id: String, name: String) {
        devices = devices.map { if (it.id == id) it.copy(deviceName = name) else it }
    }

    override suspend fun resetTotp(secretBase32: String, code: String, stepUpToken: String) {
        resetTotpCalls += 1
        resetTotpSecret = secretBase32
        resetTotpCode = code
        resetTotpToken = stepUpToken
    }
    override suspend fun completeRegistration(
        ticket: String,
        device: DeviceRegistrationInput,
    ): AuthTokens = error("unused")

    override suspend fun beginPasskeyLogin(): PasskeyOptions = loginOptions ?: error("unused")
    override suspend fun completePasskeyLogin(
        flowId: String,
        responseJson: String,
    ): PasskeyLoginResult = loginResult ?: error("unused")
    override suspend fun verifyLoginTotp(
        ticket: String,
        code: String,
        device: DeviceRegistrationInput,
    ): AuthTokens = error("unused")

    override suspend fun refresh(): AuthTokens = error("unused")
    override suspend fun approveDevice(id: String, stepUpToken: String) = error("unused")
    override suspend fun revokeDevice(id: String, stepUpToken: String) = error("unused")
    override suspend fun revokeAllDevices(stepUpToken: String, keepCurrent: Boolean): Int = error("unused")
    override suspend fun logout() = Unit
    override suspend fun deleteAccount(stepUpToken: String) = error("unused")
    override suspend fun beginAddPasskey(stepUpToken: String): PasskeyOptions {
        addPasskeyCalls += 1
        return addPasskeyOptions
    }

    override suspend fun completeAddPasskey(
        flowId: String,
        responseJson: String,
    ): PasskeyRegistrationComplete {
        completeAddPasskeyCalls += 1
        return addPasskeyComplete
    }

    override suspend fun listPasskeys(): List<PasskeyView> = passkeys

    override suspend fun renamePasskey(id: String, label: String) {
        passkeys = passkeys.map { if (it.id == id) it.copy(label = label) else it }
    }

    override suspend fun removePasskey(id: String, stepUpToken: String) {
        removedPasskeys += id
        passkeys = passkeys.filterNot { it.id == id }
    }

    override suspend fun beginStepUp(action: String): PasskeyOptions = stepUpOptions
    override suspend fun verifyStepUp(
        flowId: String,
        webauthnResponseJson: String,
        totpCode: String,
    ): StepUpToken = stepUpToken

    override suspend fun recoverPasskeyWithTotp(
        phone: String,
        totpCode: String,
        recoveryCode: String,
    ): String = error("unused")

    override suspend fun startRecoveryPasskeySms(phone: String, totpCode: String): SmsStart =
        smsStart ?: error("unused")

    override suspend fun verifyRecoveryPasskeySms(
        phone: String,
        challengeId: String,
        code: String,
    ): String = recoverySmsTicket ?: error("unused")

    override suspend fun recoverTotpWithPasskey(loginTicket: String, recoveryCode: String): String =
        error("unused")

    override suspend fun startRecoverySms(loginTicket: String, phone: String): SmsStart =
        smsStart ?: error("unused")

    override suspend fun verifyRecoverySms(
        loginTicket: String,
        phone: String,
        challengeId: String,
        code: String,
    ): String = recoverySmsTicket ?: error("unused")

    override suspend fun startRecovery(phone: String, codes: List<String>): RecoveryStart {
        startRecoveryCalls += 1
        return startRecoveryResult ?: error("unused")
    }

    override suspend fun claimRecovery(requestId: String, claimSecret: String): String {
        claimRecoveryCalls += 1
        return claimRecoveryTicket
    }
    var recoveryRequests: List<RecoveryRequest> = emptyList()
    var cancelledRecoveries: List<String> = emptyList()

    override suspend fun cancelRecovery(requestId: String) {
        cancelledRecoveries += requestId
        recoveryRequests = recoveryRequests.filterNot { it.requestId == requestId }
    }

    override suspend fun listRecoveryRequests(): List<RecoveryRequest> = recoveryRequests
}

private class FakePasskeyProvider(
    private val assertionJson: String,
    private val createJson: String = "{}",
) : PasskeyProvider {
    override suspend fun create(optionsJson: String): String = createJson

    override suspend fun get(optionsJson: String): String = assertionJson
}

private class FakePushRegistrar : PushRegistrar {
    var synced = 0
    var unregistered = 0

    override suspend fun syncIfActive() {
        synced += 1
    }

    override suspend fun registerToken(token: String) = Unit

    override suspend fun unregister() {
        unregistered += 1
    }
}

private class FakeRecoveryStore : RecoveryRequestStore {
    var pending: PendingRecoveryRequest? = null
    var saved = 0
    var cleared = 0

    override fun save(request: PendingRecoveryRequest) {
        pending = request
        saved += 1
    }

    override fun load(): PendingRecoveryRequest? = pending

    override fun clear() {
        pending = null
        cleared += 1
    }
}
