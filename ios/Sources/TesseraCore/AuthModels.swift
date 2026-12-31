import Foundation

public struct AuthApiError: Error, LocalizedError, Sendable, Equatable {
    public let status: Int
    public let code: String
    public let retryAfterSeconds: Int?

    public init(status: Int, code: String, retryAfterSeconds: Int? = nil) {
        self.status = status
        self.code = code
        self.retryAfterSeconds = retryAfterSeconds
    }

    public var isUnauthorized: Bool {
        status == 401
    }

    public var errorDescription: String? {
        "auth request failed (\(status)): \(code)"
    }
}

public struct SmsStart: Sendable, Equatable {
    public let challengeId: String
    public let expiresIn: Int
}

public struct SmsVerify: Sendable, Equatable {
    public let mode: String
    public let ticket: String?
}

public struct PasskeyOptions: Sendable, Equatable {
    public let flowId: String
    public let optionsJson: String
}

public struct PasskeyView: Sendable, Equatable, Identifiable {
    public let id: String
    public let label: String?
    public let createdAt: String?
    public let lastUsedAt: String?
    public let backedUp: Bool?
    public let deviceType: String?
    public let transports: [String]

    public init(
        id: String,
        createdAt: String?,
        lastUsedAt: String?,
        backedUp: Bool?,
        deviceType: String?,
        transports: [String],
        label: String? = nil
    ) {
        self.id = id
        self.label = label
        self.createdAt = createdAt
        self.lastUsedAt = lastUsedAt
        self.backedUp = backedUp
        self.deviceType = deviceType
        self.transports = transports
    }
}

public struct PasskeyRegistrationComplete: Sendable, Equatable {
    public let credentialId: String
    public let verified: Bool
}

public struct TotpEnrollment: Sendable, Equatable {
    public let confirmed: Bool
}

public struct PasskeyLoginResult: Sendable, Equatable {
    public let ticket: String
    public let suggestedSignalDeviceId: Int
}

public struct AuthTokens: Sendable, Equatable {
    public let accessToken: String
    public let refreshToken: String
    public let expiresIn: Int
    public let expiresAt: Date
    public let tokenType: String
    public let deviceStatus: String
    public let accountId: String?
}

public struct DevicePublicPreKey: Sendable, Equatable {
    public let id: Int
    public let publicKey: String
    public let signature: String?

    public init(id: Int, publicKey: String, signature: String? = nil) {
        self.id = id
        self.publicKey = publicKey
        self.signature = signature
    }
}

public struct PreKeyBundleView: Sendable, Equatable {
    public let deviceId: Int
    public let registrationId: Int
    public let identityKey: String
    public let signedPreKey: DevicePublicPreKey
    public let kyberPreKey: DevicePublicPreKey
    public let oneTimePreKey: DevicePublicPreKey?
}

public struct DeviceIdentityView: Sendable, Equatable {
    public let accountId: String
    public let deviceUuid: String
    public let routingId: String
    public let signalDeviceId: Int
    public let identityKey: String
}

public struct ResolvedDeviceView: Sendable, Equatable {
    public let deviceUuid: String
    public let routingId: String
    public let signalDeviceId: Int
}

public struct ResolvedPreKeyBundleView: Sendable, Equatable {
    public let accountId: String
    public let deviceUuid: String
    public let routingId: String
    public let bundle: PreKeyBundleView
    public let devices: [ResolvedDeviceView]
}

public struct DeviceView: Sendable, Equatable, Identifiable {
    public let id: String
    public let routingId: String
    public let signalDeviceId: Int
    public let platform: String
    public let status: String
    public let deviceName: String?
    public let createdAt: String?
    public let trustedAt: String?
    public let lastSeenAt: String?
    public let current: Bool
}

public struct StepUpToken: Sendable, Equatable {
    public let stepUpToken: String
    public let expiresAt: String
}

public struct RecoveryStart: Sendable, Equatable {
    public let requestId: String
    public let claimSecret: String
    public let notBefore: String
    public let expiresAt: String
}

public struct RecoveryRequest: Sendable, Equatable {
    public let requestId: String
    public let requestedAt: String
    public let notBefore: String
    public let expiresAt: String
}

public struct PushTokenRegistration: Sendable, Equatable {
    public let id: String
    public let provider: String
}

public struct ConversationSummary: Sendable, Equatable {
    public let conversationID: String
    public let lastMessageID: String
    public let lastBody: Data
    public let lastReceivedAt: Date
    public let lastDirection: MessageDirection
    public let lastStatus: String
}

/// Token persistence abstraction so the auth client can be tested without
/// Keychain and the production path uses `KeychainTokenStore`.
public protocol AuthTokenStore: AnyObject {
    func load() throws -> TokenBundle?
    func save(_ bundle: TokenBundle) throws
    func clear() throws
}

/// Builds the public iOS device registration object. The caller supplies the
/// real libsignal store-backed implementation; tests supply a fake.
public protocol DeviceRegistrationProviding {
    func registration(attestationToken: String) throws -> [String: Any]
}

/// Public key directory used by chat/session establishment. The auth client
/// implements it; tests and offline layers can supply a fake.
public protocol PreKeyDirectory {
    func getDeviceIdentity(_ deviceUuid: String) async throws -> DeviceIdentityView
    func getPreKeyBundle(_ deviceUuid: String) async throws -> PreKeyBundleView
    func resolvePreKeyBundle(_ routingId: String) async throws -> ResolvedPreKeyBundleView
    func uploadPreKeys(
        deviceUuid: String,
        signedPreKeys: [DevicePublicPreKey],
        kyberPreKeys: [DevicePublicPreKey],
        oneTimePreKeys: [DevicePublicPreKey]
    ) async throws -> Int
}

public struct LocalAttachment: Sendable, Equatable {
    public let messageId: String
    public let fileId: Data
    public let chunkCount: Int
    public let plaintextSize: Int
    public let fileName: String?
    public let mimeType: String?
    public let fileKey: Data
    public let ownerDevice: String
    public let sha256: Data
    public let expiresAt: Date

    public init(
        messageId: String,
        fileId: Data,
        chunkCount: Int,
        plaintextSize: Int,
        fileName: String?,
        mimeType: String?,
        fileKey: Data,
        ownerDevice: String,
        sha256: Data,
        expiresAt: Date
    ) {
        self.messageId = messageId
        self.fileId = fileId
        self.chunkCount = chunkCount
        self.plaintextSize = plaintextSize
        self.fileName = fileName
        self.mimeType = mimeType
        self.fileKey = fileKey
        self.ownerDevice = ownerDevice
        self.sha256 = sha256
        self.expiresAt = expiresAt
    }
}

public struct LocalAttachmentChunk: Sendable, Equatable {
    public let fileId: Data
    public let index: Int
    public let ciphertext: Data
    public let expiresAt: Date

    public init(fileId: Data, index: Int, ciphertext: Data, expiresAt: Date) {
        self.fileId = fileId
        self.index = index
        self.ciphertext = ciphertext
        self.expiresAt = expiresAt
    }
}

public struct LocalAttachmentCopy: Sendable, Equatable {
    public let messageId: String
    public let targetAccountId: String
    public let deviceUuid: String
    public let routingId: String
    public let signalDeviceId: Int
    public let sync: Bool
    public let fileId: Data
    public let chunkCount: Int
    public let plaintextSize: Int
    public let fileName: String?
    public let mimeType: String?
    public let fileKey: Data
    public let sha256: Data
    public let expiresAt: Date
}

/// Local ordered history abstraction used by ChatTransport.
public protocol ChatHistory {
    func insert(_ message: LocalMessage) throws
    func getMessage(id: String) throws -> LocalMessage?
    func updateMessageStatus(id: String, status: String) throws
    func insertAttachment(_ attachment: LocalAttachment) throws
    func insertChunk(_ chunk: LocalAttachmentChunk) throws
    func insertAttachmentCopy(_ copy: LocalAttachmentCopy) throws
    func attachmentCopies(messageId: String) throws -> [LocalAttachmentCopy]
    func attachmentChunks(fileId: Data) throws -> [LocalAttachmentChunk]
}
