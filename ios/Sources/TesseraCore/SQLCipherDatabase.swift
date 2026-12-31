import Foundation
import SQLCipher

private let tesseraSQLiteTransient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

public enum SQLCipherValue: Sendable {
    case null
    case integer(Int64)
    case real(Double)
    case text(String)
    case blob(Data)

    public var textValue: String? {
        if case .text(let value) = self { return value }
        return nil
    }

    public var blobValue: Data? {
        if case .blob(let value) = self { return value }
        return nil
    }

    public var intValue: Int64? {
        if case .integer(let value) = self { return value }
        return nil
    }
}

/// Thin, non-logging SQLCipher wrapper. The key is applied with SQLCipher's
/// `PRAGMA key` hex form and `PRAGMA cipher_version` is checked, so a build
/// without SQLCipher fails closed instead of writing plaintext SQLite.
///
/// The database is opened in WAL mode and with secure_delete. The caller is
/// responsible for supplying a 256-bit random DEK released by
/// `SecureEnclaveKeyVault` and for file protection/exclusion from backup.
public final class SQLCipherDatabase {
    private var handle: OpaquePointer?
    private let lock = NSLock()

    public init(path: String, key: Data) throws {
        guard key.count == 32 else {
            throw TesseraError.invalidInput("SQLCipher key must be 256 bits")
        }
        var db: OpaquePointer?
        let flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX
        let rc = sqlite3_open_v2(path, &db, flags, nil)
        guard rc == SQLITE_OK, let opened = db else {
            if let db { sqlite3_close_v2(db) }
            throw TesseraError.storage("sqlite3_open_v2 failed: \(rc)")
        }
        self.handle = opened
        sqlite3_busy_timeout(opened, 5_000)
        do {
            try exec("PRAGMA key = \"x'\(Hex.encode(key))'\"")
            try exec("PRAGMA cipher_memory_security = ON")
            try exec("PRAGMA secure_delete = ON")
            try exec("PRAGMA foreign_keys = ON")
            try exec("PRAGMA journal_mode = WAL")
            let versionRows = try query("PRAGMA cipher_version")
            guard let version = versionRows.first?["cipher_version"]?.textValue,
                  !version.isEmpty else {
                throw TesseraError.storage("SQLCipher is not active")
            }
        } catch {
            sqlite3_close_v2(opened)
            self.handle = nil
            throw error
        }
    }

    deinit {
        if let handle { sqlite3_close_v2(handle) }
    }

    public func execute(_ sql: String, _ bindings: [SQLCipherValue] = []) throws {
        lock.lock()
        defer { lock.unlock() }
        guard let handle else { throw TesseraError.storage("database is closed") }
        var statement: OpaquePointer?
        let rc = sqlite3_prepare_v2(handle, sql, -1, &statement, nil)
        guard rc == SQLITE_OK, let statement else {
            throw TesseraError.storage("sqlite3_prepare_v2 failed: \(errorMessage(handle))")
        }
        defer { sqlite3_finalize(statement) }
        try bind(bindings, to: statement)
        let step = sqlite3_step(statement)
        guard step == SQLITE_DONE || step == SQLITE_ROW else {
            throw TesseraError.storage("sqlite3_step failed: \(errorMessage(handle))")
        }
    }

    public func query(_ sql: String, _ bindings: [SQLCipherValue] = []) throws -> [[String: SQLCipherValue]] {
        lock.lock()
        defer { lock.unlock() }
        guard let handle else { throw TesseraError.storage("database is closed") }
        var statement: OpaquePointer?
        let rc = sqlite3_prepare_v2(handle, sql, -1, &statement, nil)
        guard rc == SQLITE_OK, let statement else {
            throw TesseraError.storage("sqlite3_prepare_v2 failed: \(errorMessage(handle))")
        }
        defer { sqlite3_finalize(statement) }
        try bind(bindings, to: statement)
        var rows: [[String: SQLCipherValue]] = []
        while true {
            let step = sqlite3_step(statement)
            if step == SQLITE_ROW {
                var row: [String: SQLCipherValue] = [:]
                for index in 0..<sqlite3_column_count(statement) {
                    let column = sqlite3_column_name(statement, index).map { String(cString: $0) } ?? ""
                    row[column] = value(statement, index: index)
                }
                rows.append(row)
            } else if step == SQLITE_DONE {
                break
            } else {
                throw TesseraError.storage("sqlite3_step failed: \(errorMessage(handle))")
            }
        }
        return rows
    }

    private func exec(_ sql: String) throws {
        lock.lock()
        defer { lock.unlock() }
        guard let handle else { throw TesseraError.storage("database is closed") }
        var error: UnsafeMutablePointer<CChar>?
        let rc = sqlite3_exec(handle, sql, nil, nil, &error)
        if rc != SQLITE_OK {
            let message = error.map { String(cString: $0) } ?? "unknown"
            if let error { sqlite3_free(error) }
            throw TesseraError.storage("sqlite3_exec failed: \(message)")
        }
    }

    private func bind(_ bindings: [SQLCipherValue], to statement: OpaquePointer) throws {
        for (offset, value) in bindings.enumerated() {
            let index = Int32(offset + 1)
            let rc: Int32
            switch value {
            case .null:
                rc = sqlite3_bind_null(statement, index)
            case .integer(let value):
                rc = sqlite3_bind_int64(statement, index, value)
            case .real(let value):
                rc = sqlite3_bind_double(statement, index, value)
            case .text(let value):
                rc = value.withCString {
                    sqlite3_bind_text(statement, index, $0, -1, tesseraSQLiteTransient)
                }
            case .blob(let value):
                rc = value.withUnsafeBytes {
                    sqlite3_bind_blob(statement, index, $0.baseAddress, Int32(value.count), tesseraSQLiteTransient)
                }
            }
            guard rc == SQLITE_OK else {
                throw TesseraError.storage("sqlite3_bind failed: \(rc)")
            }
        }
    }

    private func value(_ statement: OpaquePointer, index: Int32) -> SQLCipherValue {
        switch sqlite3_column_type(statement, index) {
        case SQLITE_INTEGER:
            return .integer(sqlite3_column_int64(statement, index))
        case SQLITE_FLOAT:
            return .real(sqlite3_column_double(statement, index))
        case SQLITE_TEXT:
            let count = Int(sqlite3_column_bytes(statement, index))
            if let pointer = sqlite3_column_text(statement, index) {
                let buffer = UnsafeBufferPointer(start: pointer, count: count)
                return .text(String(decoding: buffer, as: UTF8.self))
            }
            return .text("")
        case SQLITE_BLOB:
            let count = Int(sqlite3_column_bytes(statement, index))
            if let pointer = sqlite3_column_blob(statement, index) {
                return .blob(Data(bytes: pointer, count: count))
            }
            return .blob(Data())
        default:
            return .null
        }
    }

    private func errorMessage(_ handle: OpaquePointer) -> String {
        guard let pointer = sqlite3_errmsg(handle) else { return "unknown" }
        return String(cString: pointer)
    }
}
