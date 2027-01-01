package com.tessera.core

import android.content.Context
import com.tessera.core.auth.AccessTokenProvider
import com.tessera.core.auth.AttestationProvider
import com.tessera.core.auth.OwnDevice
import com.tessera.core.auth.AndroidKeystoreDpopKey
import com.tessera.core.auth.PreKeyDirectory
import com.tessera.core.auth.DpopProofFactory
import com.tessera.core.auth.EncryptedAuthTokenStore
import com.tessera.core.auth.StoredAccessTokenProvider
import com.tessera.core.auth.TesseraAuthClient
import com.tessera.core.auth.TesseraAuthClientFactory
import com.tessera.core.chat.ChatTransport
import com.tessera.core.chat.LocalChatHistory
import com.tessera.core.contacts.LocalContacts
import com.tessera.core.relay.EnvelopeTransport
import com.tessera.core.relay.RelayClient
import com.tessera.core.relay.RelayClientFactory
import com.tessera.core.relay.RelayWakeClient
import com.tessera.core.relay.RelayWakeClientFactory
import com.tessera.core.retention.LocalHistory
import com.tessera.core.retention.PurgeResult
import com.tessera.core.retention.RetentionPolicy
import com.tessera.core.retention.RetentionScheduler
import com.tessera.core.signal.SignalSessionManager
import com.tessera.core.signal.SqlCipherSignalStoreBackend
import com.tessera.core.signal.TesseraSignalProtocolStore
import com.tessera.core.storage.TesseraDatabase
import org.signal.libsignal.protocol.SignalProtocolAddress
import java.security.SecureRandom
import java.time.Clock

/**
 * Public integration surface for a future UI. It deliberately contains no
 * screens and no implicit login/network policy. Opening it requires hardware-
 * backed Keystore keys for the DB, DPoP and auth tokens.
 *
 * The account identifier and device id must come from the authenticated
 * account; deviceId is the libsignal device id (1..127), not the server UUID.
 */
class TesseraCore private constructor(
    val database: TesseraDatabase,
    val signalStore: TesseraSignalProtocolStore,
    val sessions: SignalSessionManager,
    val history: LocalHistory,
    val contacts: LocalContacts,
    val tokenStore: EncryptedAuthTokenStore,
    val dpopKey: AndroidKeystoreDpopKey,
    private val clock: Clock,
) {
    val localAccountId: String get() = sessions.localAddress.name
    val localDeviceId: Int get() = sessions.localAddress.deviceId

    fun purgeExpired(): PurgeResult {
        val result = history.purgeExpired(clock.millis())
        if (result.deletedMessages + result.deletedAttachments +
            result.deletedChunks + result.deletedThumbnails > 0
        ) {
            database.vacuum()
        }
        return result
    }

    /** Explicit local-only wipe of all retained message/attachment history. */
    fun purgeAllHistory(): PurgeResult {
        val result = history.purgeAll()
        if (result.deletedMessages + result.deletedAttachments +
            result.deletedChunks + result.deletedThumbnails > 0
        ) {
            database.vacuum()
        }
        return result
    }

    /** Explicit local-only deletion of one conversation's retained history. */
    fun deleteConversation(conversationId: String): PurgeResult {
        val result = history.deleteConversation(conversationId)
        if (result.deletedMessages + result.deletedAttachments +
            result.deletedChunks + result.deletedThumbnails > 0
        ) {
            database.vacuum()
        }
        return result
    }

    fun newRelayClient(baseUrl: String, pins: List<String>): RelayClient {
        val tokenProvider = StoredAccessTokenProvider(tokenStore) {
            clock.millis() / 1000L
        }
        return newRelayClient(baseUrl, pins, tokenProvider)
    }

    /**
     * Relay client bound to the caller's auth provider. Pass the same
     * [TesseraAuthClient] used by the UI so token rotation has one mutex and a
     * 401 can refresh/re-sign without racing another refresh family.
     */
    fun newRelayClient(
        baseUrl: String,
        pins: List<String>,
        tokenProvider: AccessTokenProvider,
    ): RelayClient {
        val proofFactory = DpopProofFactory(dpopKey, clock)
        return RelayClientFactory.create(baseUrl, pins, tokenProvider, proofFactory)
    }

    /**
     * Wires the 1:1 chat transport to the caller's auth provider and relay.
     * Device UUID and routing id come from the server device list and are
     * passed explicitly; the local Signal address is the account+signal id.
     */
    fun newChatTransport(
        directory: PreKeyDirectory,
        relay: EnvelopeTransport,
        localDeviceUuid: String,
        localRoutingId: String,
        ownDevices: suspend () -> List<OwnDevice> = { emptyList() },
        remote: com.tessera.core.auth.RemoteFederationTransport? = null,
        localAddress: String? = null,
    ): ChatTransport = ChatTransport(
        directory = directory,
        relay = relay,
        history = LocalChatHistory(history),
        sessions = sessions,
        localAccountId = sessions.localAddress.name,
        localDeviceId = sessions.localAddress.deviceId,
        localDeviceUuid = localDeviceUuid,
        localRoutingId = localRoutingId,
        ownDevices = ownDevices,
        isBlocked = { contacts.isBlocked(it) },
        clock = { clock.millis() },
        remote = remote,
        localAddress = localAddress,
    )

    fun newWakeClient(
        baseUrl: String,
        pins: List<String>,
        tokenProvider: AccessTokenProvider,
        onWake: () -> Unit,
    ): RelayWakeClient = RelayWakeClientFactory.create(
        baseUrl = baseUrl,
        pins = pins,
        tokenProvider = tokenProvider,
        dpopProofFactory = DpopProofFactory(dpopKey, clock),
        onWake = onWake,
    )

    fun newAuthClient(
        baseUrl: String,
        pins: List<String>,
        attestationProvider: AttestationProvider = AttestationProvider { _ -> null },
    ): TesseraAuthClient {
        val proofFactory = DpopProofFactory(dpopKey, clock)
        return TesseraAuthClientFactory.create(
            baseUrl = baseUrl,
            pins = pins,
            dpopProofFactory = proofFactory,
            tokenStore = tokenStore,
            clock = clock,
            attestationProvider = attestationProvider,
        )
    }

    fun scheduleRetention(context: Context) {
        RetentionScheduler.schedulePeriodic(context)
        RetentionScheduler.purgeNow(context)
    }

    fun close() {
        database.close()
    }

    companion object {
        fun open(
            context: Context,
            accountId: String,
            deviceId: Int,
            clock: Clock = Clock.systemUTC(),
            random: SecureRandom = SecureRandom(),
        ): TesseraCore {
            require(accountId.isNotBlank()) { "accountId is required" }
            require(deviceId in 1..127) { "deviceId must be 1..127" }
            val appContext = context.applicationContext
            val database = TesseraDatabase.openProduction(appContext)
            val backend = SqlCipherSignalStoreBackend(database.writable)
            val signalStore = TesseraSignalProtocolStore(
                backend = backend,
                clock = { clock.millis() },
                random = random,
            )
            val address = SignalProtocolAddress(accountId, deviceId)
            val sessions = SignalSessionManager(
                store = signalStore,
                localAddress = address,
                clock = { clock.millis() },
                random = random,
            )
            return TesseraCore(
                database = database,
                signalStore = signalStore,
                sessions = sessions,
                history = LocalHistory(database.writable) { clock.millis() },
                contacts = LocalContacts(database.writable) { clock.millis() },
                tokenStore = EncryptedAuthTokenStore(appContext),
                dpopKey = AndroidKeystoreDpopKey.getOrCreate(appContext),
                clock = clock,
            )
        }
    }
}
