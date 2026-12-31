import argon2
import Foundation

public enum Argon2idError: Error, Sendable {
    case failed(Int32)
    case verifyFailed(Int32)
}

/// Thin Swift wrapper over the reference C implementation of Argon2id. The
/// parameters match docs/crypto-spec.md: m=64 MiB, t=3, p=1, 16-byte salt,
/// 32-byte output, PHC-encoded. No Argon2 implementation is written here.
public enum Argon2id {
    public static let memoryKiB: UInt32 = 64 * 1024
    public static let iterations: UInt32 = 3
    public static let parallelism: UInt32 = 1
    public static let hashLength: UInt32 = 32
    public static let saltLength = 16

    public static func hash(
        _ password: String,
        salt: Data,
        memoryKiB: UInt32 = memoryKiB,
        iterations: UInt32 = iterations,
        parallelism: UInt32 = parallelism,
        hashLength: UInt32 = hashLength
    ) throws -> String {
        guard salt.count >= 8 else {
            throw TesseraError.invalidInput("Argon2 salt is too short")
        }
        let passwordBytes = Array(password.utf8)
        let saltBytes = Array(salt)
        var encoded = [CChar](repeating: 0, count: 512)
        let result = passwordBytes.withUnsafeBytes { passwordPointer in
            saltBytes.withUnsafeBytes { saltPointer in
                encoded.withUnsafeMutableBufferPointer { outputPointer in
                    argon2id_hash_encoded(
                        iterations,
                        memoryKiB,
                        parallelism,
                        passwordPointer.baseAddress,
                        passwordPointer.count,
                        saltPointer.baseAddress,
                        saltPointer.count,
                        Int(hashLength),
                        outputPointer.baseAddress,
                        outputPointer.count
                    )
                }
            }
        }
        // The reference C API returns 0 (ARGON2_OK) on success.
        guard result == 0 else {
            throw Argon2idError.failed(result)
        }
        return String(cString: encoded)
    }

    public static func verify(_ password: String, encoded: String) -> Bool {
        let passwordBytes = Array(password.utf8)
        let result = passwordBytes.withUnsafeBytes { passwordPointer in
            encoded.withCString { encodedPointer in
                argon2id_verify(
                    encodedPointer,
                    passwordPointer.baseAddress,
                    passwordPointer.count
                )
            }
        }
        return result == 0
    }

    public static func randomSalt() -> Data {
        var bytes = [UInt8](repeating: 0, count: saltLength)
        for index in bytes.indices {
            bytes[index] = UInt8.random(in: 0...255)
        }
        return Data(bytes)
    }
}
