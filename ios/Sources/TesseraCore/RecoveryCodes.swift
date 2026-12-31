import Foundation

public struct RecoveryCodeSet: Sendable, Equatable {
    public let codes: [String]
    public let hashes: [String]

    public init(codes: [String], hashes: [String]) {
        self.codes = codes
        self.hashes = hashes
    }
}

/// Generates 10 independent 128-bit recovery codes and their Argon2id PHC
/// hashes. Only plaintext codes are shown once; only hashes go to the server.
public enum RecoveryCodes {
    public static let count = 10
    public static let codeBytes = 16

    public static func generate() throws -> RecoveryCodeSet {
        var codes = [String]()
        codes.reserveCapacity(count)
        while codes.count < count {
            let bytes = (0..<codeBytes).map { _ in UInt8.random(in: 0...255) }
            let code = Base32.encode(Data(bytes))
            if !codes.contains(code) {
                codes.append(code)
            }
        }
        let hashes = try codes.map { code in
            try Argon2id.hash(code, salt: Argon2id.randomSalt())
        }
        return RecoveryCodeSet(codes: codes, hashes: hashes)
    }
}
