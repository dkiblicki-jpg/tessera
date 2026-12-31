import Foundation
import LibSignalClient

public enum TesseraSessionError: Error, Sendable {
    case notBootstrapped
    case noAccount
    case noCurrentDevice
}

/// App-level bootstrap around `TesseraClient` and the auth local address.
///
/// The local Signal store must eventually use the account id as the protocol
/// address name. Before registration that id is unknown, so the session opens
/// with a placeholder address, performs auth, reads the JWT subject and current
/// device, then reopens the same SQLCipher/Signal store with the real address.
/// Token storage stays in the Keychain.
@MainActor
public final class TesseraSession {
    public private(set) var client: TesseraClient?

    private let applicationSupportDirectory: URL
    private let keychainService: String
    private let relayBaseURL: URL
    private let spkiPins: [String]
    private let dpopKey: DPoPKey
    private let attestationProvider: AttestationProvider
    private let deviceName: String
    private let backgroundTaskIdentifier: String
    private var activeAccountId: String?
    private var activeSignalDeviceId: Int?

    public init(
        applicationSupportDirectory: URL,
        keychainService: String,
        relayBaseURL: URL,
        spkiPins: [String],
        dpopKey: DPoPKey,
        attestationProvider: AttestationProvider,
        deviceName: String,
        backgroundTaskIdentifier: String
    ) {
        self.applicationSupportDirectory = applicationSupportDirectory
        self.keychainService = keychainService
        self.relayBaseURL = relayBaseURL
        self.spkiPins = spkiPins
        self.dpopKey = dpopKey
        self.attestationProvider = attestationProvider
        self.deviceName = deviceName
        self.backgroundTaskIdentifier = backgroundTaskIdentifier
    }

    public var auth: TesseraAuthClient {
        get throws {
            guard let client else { throw TesseraSessionError.notBootstrapped }
            return client.auth
        }
    }

    /// Opens the local database/auth layer with a placeholder Signal address.
    public func bootstrap() throws {
        guard client == nil else { return }
        let placeholder = try ProtocolAddress(name: "unregistered", deviceId: 1)
        client = try TesseraClient.open(
            applicationSupportDirectory: applicationSupportDirectory,
            keychainService: keychainService,
            relayBaseURL: relayBaseURL,
            spkiPins: spkiPins,
            dpopKey: dpopKey,
            attestationProvider: attestationProvider,
            deviceName: deviceName,
            localAddress: placeholder,
            backgroundTaskIdentifier: backgroundTaskIdentifier
        )
    }

    /// Resumes an existing token session. Returns false when there is no
    /// account token. Reopens the Signal store under the authenticated account
    /// id and the current device's Signal id.
    @discardableResult
    public func resume() async throws -> Bool {
        try bootstrap()
        guard let client else { throw TesseraSessionError.notBootstrapped }
        guard let accountId = try await client.auth.accountId() else {
            return false
        }
        let devices = try await client.auth.listDevices()
        guard let current = devices.first(where: { $0.current }) else {
            throw TesseraSessionError.noCurrentDevice
        }
        if activeAccountId == accountId &&
            activeSignalDeviceId == current.signalDeviceId {
            return true
        }
        self.client = try open(
            accountId: accountId,
            signalDeviceId: current.signalDeviceId
        )
        activeAccountId = accountId
        activeSignalDeviceId = current.signalDeviceId
        return true
    }

    /// Called by the UI after registration/login tokens were stored.
    @discardableResult
    public func finishAuthentication() async throws -> Bool {
        try await resume()
    }

    public func currentDevice() async throws -> DeviceView {
        guard let client else { throw TesseraSessionError.notBootstrapped }
        let devices = try await client.auth.listDevices()
        guard let current = devices.first(where: { $0.current }) else {
            throw TesseraSessionError.noCurrentDevice
        }
        return current
    }

    public func makeChat() async throws -> ChatTransport {
        guard let client else { throw TesseraSessionError.notBootstrapped }
        guard let accountId = try await client.auth.accountId() else {
            throw TesseraSessionError.noAccount
        }
        let current = try await currentDevice()
        return client.makeChat(localAccountId: accountId, current: current)
    }

    /// Deletes the server account, clears tokens and wipes local messages,
    /// attachments, contacts and Signal protocol state. The client is released
    /// even if the local wipe reports an error, because the server has already
    /// accepted irreversible deletion.
    public func deleteAccount(stepUpToken: String) async throws {
        guard let client else {
            throw TesseraSessionError.notBootstrapped
        }
        try await client.auth.deleteAccount(stepUpToken: stepUpToken)
        defer {
            self.client = nil
            activeAccountId = nil
            activeSignalDeviceId = nil
        }
        try client.wipeLocalData()
    }

    public func signOut() async throws {
        guard let client else {
            activeAccountId = nil
            activeSignalDeviceId = nil
            return
        }
        try await client.auth.logout()
        try? client.wipeLocalData()
        self.client = nil
        activeAccountId = nil
        activeSignalDeviceId = nil
    }

    private func open(accountId: String, signalDeviceId: Int) throws -> TesseraClient {
        let address = try ProtocolAddress(
            name: accountId,
            deviceId: UInt32(signalDeviceId)
        )
        return try TesseraClient.open(
            applicationSupportDirectory: applicationSupportDirectory,
            keychainService: keychainService,
            relayBaseURL: relayBaseURL,
            spkiPins: spkiPins,
            dpopKey: dpopKey,
            attestationProvider: attestationProvider,
            deviceName: deviceName,
            localAddress: address,
            backgroundTaskIdentifier: backgroundTaskIdentifier
        )
    }
}
