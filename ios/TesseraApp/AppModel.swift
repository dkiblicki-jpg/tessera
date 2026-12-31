import Foundation
import SwiftUI
import TesseraCore

@MainActor
final class AppModel: ObservableObject {
    enum Phase: Equatable {
        case loading
        case configuration(String)
        case unauthenticated
        case pendingApproval
        case authenticated
    }

    @Published private(set) var phase: Phase = .loading
    @Published private(set) var devices: [DeviceView] = []
    @Published private(set) var contacts: [LocalContact] = []
    @Published private(set) var blockedAccounts: Set<String> = []
    @Published private(set) var conversations: [ConversationSummary] = []
    @Published private(set) var recoveryRequests: [RecoveryRequest] = []
    @Published private(set) var currentDevice: DeviceView?
    @Published private(set) var passkeys: [PasskeyView] = []
    @Published private(set) var supportEmail = ""
    @Published var error: String?
    @Published var busy = false

    private var session: TesseraSession?
    private var chat: ChatTransport?
    private var wake: RelayWakeClient?
    private var push: TesseraPushCoordinator?

    func start() async {
        let config: AppConfig
        do {
            config = try AppConfig.fromBundle()
        } catch {
            phase = .configuration(error.localizedDescription)
            return
        }
        do {
            let keychain = KeychainStore(service: config.keychainService)
            let dpopKey = try DPoPKey.loadOrCreate(keychain: keychain)
            let session = TesseraSession(
                applicationSupportDirectory: config.applicationSupportDirectory,
                keychainService: config.keychainService,
                relayBaseURL: config.authBaseURL,
                spkiPins: config.pins,
                dpopKey: dpopKey,
                attestationProvider: AppleAppAttestProvider(),
                deviceName: config.deviceName,
                backgroundTaskIdentifier: config.backgroundTaskIdentifier
            )
            self.session = session
            supportEmail = config.supportEmail
            try session.bootstrap()
            if try await session.resume() {
                try await activate()
            } else {
                phase = .unauthenticated
            }
        } catch {
            self.error = error.localizedDescription
            phase = .unauthenticated
        }
    }

    func auth() throws -> TesseraAuthClient {
        guard let session else {
            throw TesseraSessionError.notBootstrapped
        }
        return try session.auth
    }

    func finishAuthentication() async throws {
        guard let session else {
            throw TesseraSessionError.notBootstrapped
        }
        if try await session.finishAuthentication() {
            try await activate()
        } else {
            phase = .unauthenticated
        }
    }

    func reload() async {
        guard let client = session?.client else { return }
        do {
            contacts = try client.contacts.list()
            blockedAccounts = try client.contacts.blockedAccountIDs()
            conversations = try client.history.conversations()
            devices = try await client.auth.listDevices()
            passkeys = (try? await client.auth.listPasskeys()) ?? []
            recoveryRequests = (try? await client.auth.listRecoveryRequests()) ?? []
        } catch {
            self.error = error.localizedDescription
        }
    }

    func renameContact(contact: LocalContact, name: String) async {
        guard let client = session?.client else { return }
        do {
            try client.contacts.upsert(peer: contact.toPeer(), displayName: name)
            await reload()
        } catch {
            self.error = error.localizedDescription
        }
    }

    func deleteConversation(contact: LocalContact) async {
        guard let client = session?.client else { return }
        do {
            _ = try client.deleteConversation(accountId: contact.accountId)
            await reload()
        } catch {
            self.error = error.localizedDescription
        }
    }

    func removeContact(contact: LocalContact) async {
        guard let client = session?.client else { return }
        do {
            _ = try client.deleteConversation(accountId: contact.accountId)
            try client.contacts.remove(accountId: contact.accountId)
            await reload()
        } catch {
            self.error = error.localizedDescription
        }
    }

    func renamePasskey(id: String, label: String) async {
        let trimmed = label.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= 64 else {
            error = "Passkey label must be 1..64 characters."
            return
        }
        guard let client = session?.client else { return }
        do {
            try await client.auth.renamePasskey(id: id, label: trimmed)
            await reload()
        } catch {
            self.error = error.localizedDescription
        }
    }

    func renameDevice(id: String, name: String) async {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= 64 else {
            error = "Device name must be 1..64 characters."
            return
        }
        guard let client = session?.client else { return }
        do {
            try await client.auth.renameDevice(id: id, name: trimmed)
            await reload()
        } catch {
            self.error = error.localizedDescription
        }
    }

    func clearHistory() async {
        guard let client = session?.client else { return }
        do {
            _ = try client.history.purgeAll()
            await reload()
        } catch {
            self.error = error.localizedDescription
        }
    }

    func setBlocked(contact: LocalContact, blocked: Bool) async {
        guard let client = session?.client else { return }
        do {
            if blocked {
                try client.contacts.block(accountId: contact.accountId)
            } else {
                try client.contacts.unblock(accountId: contact.accountId)
            }
            await reload()
        } catch {
            self.error = error.localizedDescription
        }
    }

    func messages(for contact: LocalContact) -> [LocalMessage] {
        guard let client = session?.client else { return [] }
        return (try? client.history.messages(conversationID: contact.accountId)) ?? []
    }

    func safetyNumber(for contact: LocalContact) -> SafetyNumber? {
        guard let client = session?.client else { return nil }
        return try? client.safetyNumber(
            accountId: contact.accountId,
            signalDeviceId: contact.signalDeviceId
        )
    }

    func isKeyChangePending(for contact: LocalContact) -> Bool {
        guard let client = session?.client else { return false }
        return (try? client.isKeyChangePending(
            accountId: contact.accountId,
            signalDeviceId: contact.signalDeviceId
        )) ?? false
    }

    func verifyKeyChange(for contact: LocalContact) throws {
        guard let client = session?.client else {
            throw TesseraSessionError.notBootstrapped
        }
        try client.verifyKeyChange(
            accountId: contact.accountId,
            signalDeviceId: contact.signalDeviceId
        )
    }

    func markSafetyNumberVerified(
        _ safetyNumber: String,
        for contact: LocalContact
    ) throws {
        guard let client = session?.client else {
            throw TesseraSessionError.notBootstrapped
        }
        try client.contacts.markSafetyNumberVerified(
            accountId: contact.accountId,
            safetyNumber: safetyNumber
        )
    }

    func newContact(routingId: String, displayName: String? = nil) async throws {
        guard let chat, let client = session?.client else {
            throw TesseraSessionError.notBootstrapped
        }
        let peer = try await chat.resolveContact(routingId: routingId)
        try client.contacts.upsert(peer: peer, displayName: displayName)
        await reload()
    }

    func sendText(to contact: LocalContact, body: String) async throws {
        if blockedAccounts.contains(contact.accountId) {
            throw TesseraError.invalidInput("contact is blocked locally")
        }
        guard let chat else { throw TesseraSessionError.notBootstrapped }
        _ = try await chat.sendMessage(peer: contact.toPeer(), body: body)
        await reload()
    }

    func sendAttachment(
        to contact: LocalContact,
        data: Data,
        fileName: String,
        mimeType: String?
    ) async throws {
        if blockedAccounts.contains(contact.accountId) {
            throw TesseraError.invalidInput("contact is blocked locally")
        }
        guard let chat else { throw TesseraSessionError.notBootstrapped }
        _ = try await chat.sendAttachment(
            peer: contact.toPeer(),
            fileName: fileName,
            mimeType: mimeType,
            plaintext: data
        )
        await reload()
    }

    func receive() async {
        guard let chat else { return }
        _ = try? await chat.receive()
        await reload()
    }

    func cancelRecovery(requestId: String) async {
        guard let client = session?.client else { return }
        do {
            try await client.auth.cancelRecovery(requestId: requestId)
            await reload()
        } catch {
            self.error = error.localizedDescription
        }
    }

    func deleteAccount(stepUpToken: String) async throws {
        guard let session else {
            throw TesseraSessionError.notBootstrapped
        }
        do {
            try await session.deleteAccount(stepUpToken: stepUpToken)
            await resetAfterDeletion()
        } catch {
            if session.client == nil {
                // The server deletion succeeded; only a local wipe reported an
                // error. The account is gone, so treat the session as deleted.
                await resetAfterDeletion()
                return
            }
            throw error
        }
    }

    func signOut() async {
        await push?.disable()
        wake?.stop()
        try? await session?.signOut()
        chat = nil
        wake = nil
        push = nil
        AppDelegate.shared?.pushCoordinator = nil
        contacts = []
        conversations = []
        recoveryRequests = []
        devices = []
        currentDevice = nil
        phase = .unauthenticated
    }

    private func resetAfterDeletion() async {
        wake?.stop()
        chat = nil
        wake = nil
        push = nil
        AppDelegate.shared?.pushCoordinator = nil
        contacts = []
        conversations = []
        recoveryRequests = []
        devices = []
        currentDevice = nil
        phase = .unauthenticated
        let recovery = KeychainStore(service: "com.tessera.app.recovery")
        try? recovery.delete("request_id")
        try? recovery.delete("claim_secret")
        try? recovery.delete("not_before")
    }

    private func activate() async throws {
        guard let session, let client = session.client else {
            throw TesseraSessionError.notBootstrapped
        }
        let device = try await session.currentDevice()
        currentDevice = device
        let coordinator = TesseraPushCoordinator(
            auth: client.auth,
            onOpen: { [weak self] in
                Task { await self?.wakeTriggered() }
            }
        )
        push = coordinator
        AppDelegate.shared?.pushCoordinator = coordinator
        try? await coordinator.enable()
        let wake = client.relay.makeWakeClient(onWake: { [weak self] in
            Task { await self?.wakeTriggered() }
        })
        self.wake = wake
        wake.start()
        if device.status != "active" {
            chat = nil
            phase = .pendingApproval
            await reload()
            return
        }
        chat = try await session.makeChat()
        phase = .authenticated
        await reload()
    }

    func refreshApproval() async {
        guard let session else { return }
        do {
            let device = try await session.currentDevice()
            currentDevice = device
            if device.status == "active" {
                chat = try await session.makeChat()
                phase = .authenticated
            }
            await reload()
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func wakeTriggered() async {
        if phase == .pendingApproval {
            await refreshApproval()
        } else {
            await receive()
        }
    }
}
