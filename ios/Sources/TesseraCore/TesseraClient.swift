import Foundation
import LibSignalClient

/// Composition root for a future SwiftUI layer. It deliberately contains no
/// views, navigation, auth UI, or push UI.
public final class TesseraClient {
    public let state: TesseraSignalStore
    public let signal: SignalSessionManager
    public let relay: RelayClient
    public let auth: TesseraAuthClient
    public let history: LocalHistory
    public let contacts: LocalContacts
    public let attachments: LocalAttachmentStore
    public let retention: RetentionCoordinator
    public let backgroundTasks: RetentionBackgroundTasks

    public init(state: TesseraSignalStore,
                signal: SignalSessionManager,
                relay: RelayClient,
                auth: TesseraAuthClient,
                history: LocalHistory,
                contacts: LocalContacts,
                attachments: LocalAttachmentStore,
                retentionBackgroundTaskIdentifier: String) {
        self.state = state
        self.signal = signal
        self.relay = relay
        self.auth = auth
        self.history = history
        self.contacts = contacts
        self.attachments = attachments
        let coordinator = RetentionCoordinator(history: history, attachments: attachments)
        self.retention = coordinator
        self.backgroundTasks = RetentionBackgroundTasks(
            identifier: retentionBackgroundTaskIdentifier,
            coordinator: coordinator
        )
    }

    /// Erases local messages, attachments, contacts and Signal protocol state
    /// after the server accepts account deletion. Token clearing is performed
    /// by the auth client; the SQLCipher file remains empty under the DEK.
    public func wipeLocalData() throws {
        try history.purgeAll()
        try contacts.removeAll()
        try attachments.removeAll()
        try state.wipeAll()
    }

    /// Deletes retained local messages/attachments for one conversation only.
    @discardableResult
    public func deleteConversation(accountId: String) throws -> Int {
        try history.deleteConversation(conversationID: accountId)
    }

    public func safetyNumber(accountId: String, signalDeviceId: Int) throws -> SafetyNumber {
        let address = try ProtocolAddress(
            name: accountId,
            deviceId: UInt32(signalDeviceId)
        )
        return try signal.safetyNumber(with: address)
    }

    public func isKeyChangePending(accountId: String, signalDeviceId: Int) throws -> Bool {
        let address = try ProtocolAddress(
            name: accountId,
            deviceId: UInt32(signalDeviceId)
        )
        return signal.isKeyChangePending(for: address)
    }

    public func verifyKeyChange(accountId: String, signalDeviceId: Int) throws {
        let address = try ProtocolAddress(
            name: accountId,
            deviceId: UInt32(signalDeviceId)
        )
        try signal.verifyKeyChange(for: address)
    }

    /// Builds the 1:1 chat transport once the authenticated device list has
    /// identified the current device and its account. Own devices are re-read
    /// from the auth directory for self-sync fan-out.
    public func makeChat(
        localAccountId: String,
        current: DeviceView
    ) -> ChatTransport {
        ChatTransport(
            directory: auth,
            relay: relay,
            history: history,
            sessions: signal,
            localAccountId: localAccountId,
            localDeviceId: current.signalDeviceId,
            localDeviceUuid: current.id,
            localRoutingId: current.routingId,
            ownDevices: {
                try await self.auth.listDevices().filter { $0.status == "active" }
            },
            isBlocked: { accountId in
                (try? self.contacts.isBlocked(accountId: accountId)) ?? false
            }
        )
    }

    /// Opens the encrypted local database with a Secure Enclave-wrapped DEK,
    /// wires storage/history/attachments/auth/relay, and returns the core
    /// components. The auth client refreshes tokens through the same pinned
    /// session and refresh-token store.
    public static func open(applicationSupportDirectory: URL,
                            keychainService: String,
                            relayBaseURL: URL,
                            spkiPins: [String],
                            dpopKey: DPoPKey,
                            attestationProvider: AttestationProvider,
                            deviceName: String,
                            localAddress: ProtocolAddress,
                            backgroundTaskIdentifier: String) throws -> TesseraClient {
        let databaseURL = applicationSupportDirectory.appendingPathComponent("tessera.sqlite")
        let keychain = KeychainStore(service: keychainService)
        let database = try TesseraLocalStorage.openDatabase(at: databaseURL, keychain: keychain)
        let keyValue = try SQLCipherKeyValueStorage(database: database)
        let store = try TesseraSignalStore(storage: keyValue, localAddress: localAddress)
        let signal = SignalSessionManager(store: store)
        let history = try LocalHistory(database: database)
        let contacts = try LocalContacts(database: database)
        let attachments = try LocalAttachmentStore(
            root: applicationSupportDirectory.appendingPathComponent("blobs", isDirectory: true)
        )
        let session = try RelayURLSessionFactory.make(pins: spkiPins)
        let tokenStore = KeychainTokenStore(keychain: keychain)
        let registration = SignalDeviceRegistrationProvider(
            signal: signal,
            dpopKey: dpopKey,
            deviceName: deviceName
        )
        let auth = TesseraAuthClient(
            baseURL: relayBaseURL,
            session: session,
            dpopKey: dpopKey,
            tokenStore: tokenStore,
            deviceRegistration: registration,
            attestationProvider: attestationProvider
        )
        let relay = try RelayClient(
            baseURL: relayBaseURL,
            session: session,
            dpopKey: dpopKey,
            tokenProvider: auth
        )
        return TesseraClient(
            state: store,
            signal: signal,
            relay: relay,
            auth: auth,
            history: history,
            contacts: contacts,
            attachments: attachments,
            retentionBackgroundTaskIdentifier: backgroundTaskIdentifier
        )
    }
}
