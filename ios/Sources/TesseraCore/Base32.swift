import Foundation

/// RFC 4648 Base32 (no padding), matching the Android/auth server encoding for
/// TOTP secrets and recovery codes.
public enum Base32 {
    private static let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".utf8)

    public static func encode(_ data: Data) -> String {
        guard !data.isEmpty else { return "" }
        var output = [UInt8]()
        var buffer: UInt32 = 0
        var bits = 0
        for byte in data {
            buffer = (buffer << 8) | UInt32(byte)
            bits += 8
            while bits >= 5 {
                bits -= 5
                output.append(alphabet[Int((buffer >> UInt32(bits)) & 31)])
            }
            if bits > 0 {
                buffer &= (UInt32(1) << UInt32(bits)) - 1
            }
        }
        if bits > 0 {
            output.append(alphabet[Int((buffer << UInt32(5 - bits)) & 31)])
        }
        return String(decoding: output, as: UTF8.self)
    }

    public static func decode(_ value: String) throws -> Data {
        let normalized = value.trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "=", with: "")
            .replacingOccurrences(of: "-", with: "")
            .uppercased()
        if normalized.isEmpty { return Data() }
        var output = [UInt8]()
        var buffer: UInt32 = 0
        var bits = 0
        for character in normalized {
            guard let index = alphabet.firstIndex(of: UInt8(character.asciiValue ?? 0)) else {
                throw TesseraError.invalidInput("invalid base32 character")
            }
            buffer = (buffer << 5) | UInt32(index)
            bits += 5
            if bits >= 8 {
                bits -= 8
                output.append(UInt8((buffer >> UInt32(bits)) & 0xff))
            }
            if bits > 0 {
                buffer &= (UInt32(1) << UInt32(bits)) - 1
            }
        }
        return Data(output)
    }
}
