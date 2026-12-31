import Foundation

public enum TesseraError: Error, Sendable {
    case invalidConfiguration(String)
    case invalidInput(String)
    case keychain(String)
    case secureEnclaveUnavailable
    case cryptography(String)
    case storage(String)
    case signal(String)
    case relay(String)
    case unauthenticated(String)
    case unsupported(String)
}

/// RFC 4648 base64url without padding. Used for relay ciphertexts, DPoP JWK
/// coordinates and JWS segments.
public enum Base64URL {
    public static func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public static func decode(_ value: String) throws -> Data {
        guard !value.contains("=") else {
            throw TesseraError.invalidInput("base64url padding is not allowed")
        }
        var base64 = value
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        while base64.count % 4 != 0 { base64.append("=") }
        guard let data = Data(base64Encoded: base64) else {
            throw TesseraError.invalidInput("invalid base64url")
        }
        return data
    }
}

extension SQLCipherValue {
    public var realValue: Double? {
        if case .real(let value) = self { return value }
        return nil
    }
}

public enum Hex {
    public static func encode(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }
}
