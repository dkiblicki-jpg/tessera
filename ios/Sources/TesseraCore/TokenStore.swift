import Foundation

public struct TokenBundle: Codable, Sendable, Equatable {
    public let accessToken: String
    public let refreshToken: String
    public let expiresAt: Date

    public init(accessToken: String, refreshToken: String, expiresAt: Date) {
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.expiresAt = expiresAt
    }
}

public protocol RelayTokenProvider {
    func accessToken() async throws -> String
}

/// Access/refresh tokens live only in the device-only Keychain. The direct
/// `RelayTokenProvider` path fails on an expired token; `TesseraAuthClient`
/// wraps this store and performs refresh.
public final class KeychainTokenStore: RelayTokenProvider, AuthTokenStore {
    private let keychain: KeychainStore
    private let account: String

    public init(keychain: KeychainStore, account: String = "tessera.tokens") {
        self.keychain = keychain
        self.account = account
    }

    public func save(_ bundle: TokenBundle) throws {
        let data = try JSONEncoder().encode(bundle)
        try keychain.set(data, for: account)
    }

    public func load() throws -> TokenBundle? {
        guard let data = try keychain.get(account) else { return nil }
        return try JSONDecoder().decode(TokenBundle.self, from: data)
    }

    public func clear() throws {
        try keychain.delete(account)
    }

    public func accessToken() async throws -> String {
        guard let bundle = try load() else {
            throw TesseraError.unauthenticated("no token bundle")
        }
        guard bundle.expiresAt > Date() else {
            throw TesseraError.unauthenticated("access token expired")
        }
        return bundle.accessToken
    }
}
