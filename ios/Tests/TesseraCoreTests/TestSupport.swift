import Foundation
@testable import TesseraCore

final class InMemoryKeyValueStorage: KeyValueStorage {
    private var values: [String: Data] = [:]
    private let lock = NSLock()

    func data(forKey key: String) throws -> Data? {
        lock.lock()
        defer { lock.unlock() }
        return values[key]
    }

    func setData(_ data: Data, forKey key: String) throws {
        lock.lock()
        defer { lock.unlock() }
        values[key] = data
    }

    func removeData(forKey key: String) throws {
        lock.lock()
        defer { lock.unlock() }
        values.removeValue(forKey: key)
    }
}

final class StubTokenProvider: RelayTokenProvider {
    var token: String
    init(_ token: String = "access-token") {
        self.token = token
    }

    func accessToken() async throws -> String {
        return token
    }
}

enum TestError: Error {
    case stub
}
