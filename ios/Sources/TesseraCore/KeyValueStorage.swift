import Foundation

public protocol KeyValueStorage: AnyObject {
    func data(forKey key: String) throws -> Data?
    func setData(_ data: Data, forKey key: String) throws
    func removeData(forKey key: String) throws
}

public final class SQLCipherKeyValueStorage: KeyValueStorage {
    private let database: SQLCipherDatabase

    public init(database: SQLCipherDatabase) throws {
        self.database = database
        try database.execute("""
            CREATE TABLE IF NOT EXISTS kv (
                key TEXT PRIMARY KEY NOT NULL,
                value BLOB NOT NULL
            )
            """)
    }

    public func data(forKey key: String) throws -> Data? {
        let rows = try database.query(
            "SELECT value FROM kv WHERE key = ? LIMIT 1",
            [.text(key)]
        )
        return rows.first?["value"]?.blobValue
    }

    public func setData(_ data: Data, forKey key: String) throws {
        try database.execute(
            "INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [.text(key), .blob(data)]
        )
    }

    public func removeData(forKey key: String) throws {
        try database.execute("DELETE FROM kv WHERE key = ?", [.text(key)])
    }

    /// Used only by account deletion/wipe after the server accepted deletion.
    public func removeAll() throws {
        try database.execute("DELETE FROM kv")
    }
}

/// Opens the local SQLCipher database after releasing its DEK through Secure
/// Enclave. The file and directory are excluded from iCloud/iTunes backup and
/// protected with Complete File Protection.
public enum TesseraLocalStorage {
    public static func openDatabase(at fileURL: URL,
                                    keychain: KeychainStore) throws -> SQLCipherDatabase {
        let manager = FileManager.default
        let directory = fileURL.deletingLastPathComponent()
        try manager.createDirectory(
            at: directory,
            withIntermediateDirectories: true,
            attributes: [.protectionKey: FileProtectionType.complete]
        )
        var directoryURL = directory
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try directoryURL.setResourceValues(values)

        let vault = SecureEnclaveKeyVault(keychain: keychain)
        var dataKey = try vault.loadOrCreateDataKey()
        defer { dataKey.resetBytes(in: 0..<dataKey.count) }
        let database = try SQLCipherDatabase(path: fileURL.path, key: dataKey)
        try manager.setAttributes(
            [.protectionKey: FileProtectionType.complete],
            ofItemAtPath: fileURL.path
        )
        var file = fileURL
        var fileValues = URLResourceValues()
        fileValues.isExcludedFromBackup = true
        try file.setResourceValues(fileValues)
        return database
    }
}
