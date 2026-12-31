import Foundation
import Security

/// Device-only Keychain storage. Items are never synchronizable, never
/// accessible after first unlock and never leave the trusted device through
/// iCloud Keychain. Callers must not log the values.
public final class KeychainStore {
    public let service: String

    public init(service: String) {
        self.service = service
    }

    public func set(_ data: Data, for account: String) throws {
        guard !account.isEmpty else { throw TesseraError.invalidInput("empty keychain account") }
        let base = baseQuery(account: account)
        SecItemDelete(base as CFDictionary)
        var item = base
        item[kSecValueData as String] = data
        item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw TesseraError.keychain("SecItemAdd failed: \(status)")
        }
    }

    public func get(_ account: String) throws -> Data? {
        var query = baseQuery(account: account)
        query[kSecReturnData as String] = kCFBooleanTrue
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else {
            throw TesseraError.keychain("SecItemCopyMatching failed: \(status)")
        }
        guard let data = result as? Data else {
            throw TesseraError.keychain("unexpected keychain value type")
        }
        return data
    }

    public func delete(_ account: String) throws {
        let status = SecItemDelete(baseQuery(account: account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw TesseraError.keychain("SecItemDelete failed: \(status)")
        }
    }

    private func baseQuery(account: String) -> [String: Any] {
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
            kSecUseDataProtectionKeychain as String: kCFBooleanTrue as Any,
        ]
    }
}
