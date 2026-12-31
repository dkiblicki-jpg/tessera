import CryptoKit
import Foundation

/// RFC 6238 TOTP using CryptoKit HMAC-SHA1. The server accepts a +/-1 step
/// window, six digits and a Base32 secret of at least 26 characters.
public enum TotpGenerator {
    public static let secretBytes = 20
    public static let periodSeconds: Int64 = 30
    public static let digits = 6

    public static func generateSecret() -> String {
        let bytes = (0..<secretBytes).map { _ in UInt8.random(in: 0...255) }
        return Base32.encode(Data(bytes))
    }

    public static func code(
        secretBase32: String,
        at date: Date = Date(),
        periodSeconds: Int64 = periodSeconds,
        digits: Int = digits
    ) throws -> String {
        guard periodSeconds > 0 else {
            throw TesseraError.invalidInput("period must be positive")
        }
        guard (6...10).contains(digits) else {
            throw TesseraError.invalidInput("digits must be 6..10")
        }
        let secret = try Base32.decode(secretBase32)
        guard !secret.isEmpty else {
            throw TesseraError.invalidInput("empty TOTP secret")
        }
        let counter = Int64(floor(date.timeIntervalSince1970)) / periodSeconds
        var counterBytes = UInt64(bitPattern: counter).bigEndian
        let counterData = withUnsafeBytes(of: &counterBytes) { Data($0) }
        let key = SymmetricKey(data: secret)
        let mac = HMAC<Insecure.SHA1>.authenticationCode(for: counterData, using: key)
        let hash = Array(mac)
        let offset = Int(hash[hash.count - 1] & 0x0f)
        let binary = (UInt64(hash[offset] & 0x7f) << 24)
            | (UInt64(hash[offset + 1]) << 16)
            | (UInt64(hash[offset + 2]) << 8)
            | UInt64(hash[offset + 3])
        var modulus: UInt64 = 1
        for _ in 0..<digits { modulus *= 10 }
        let value = String(binary % modulus)
        return String(repeating: "0", count: max(0, digits - value.count)) + value
    }

    public static func remainingSeconds(
        at date: Date = Date(),
        periodSeconds: Int64 = periodSeconds
    ) -> Int64 {
        let seconds = Int64(floor(date.timeIntervalSince1970))
        return periodSeconds - (seconds % periodSeconds + periodSeconds) % periodSeconds
    }
}
