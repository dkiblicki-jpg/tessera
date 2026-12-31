import Foundation
import XCTest
@testable import TesseraCore

final class AttachmentCipherTests: XCTestCase {
    private let device = "device-1"

    private func fileID(_ seed: UInt8) -> Data {
        Data(repeating: seed, count: AttachmentCipher.fileIdBytes)
    }

    func testRoundtripAcrossChunkBoundaries() throws {
        let sizes = [
            0,
            1,
            AttachmentCipher.chunkSize - 1,
            AttachmentCipher.chunkSize,
            AttachmentCipher.chunkSize + 1,
            AttachmentCipher.chunkSize * 3 + 17,
        ]
        for size in sizes {
            let plaintext = Data((0..<size).map { UInt8(truncatingIfNeeded: $0) })
            let encrypted = try AttachmentCipher.encrypt(
                plaintext,
                recipientDevice: device,
                fileID: fileID(1)
            )
            let expectedChunks = AttachmentCipher.chunkCount(for: size)
            XCTAssertEqual(encrypted.manifest.chunkCount, expectedChunks, "size \(size)")
            XCTAssertEqual(encrypted.chunks.count, expectedChunks, "size \(size)")
            XCTAssertEqual(
                try AttachmentCipher.decrypt(encrypted, recipientDevice: device),
                plaintext,
                "size \(size)"
            )
        }
    }

    func testTamperedChunkFailsAuthentication() throws {
        let encrypted = try AttachmentCipher.encrypt(
            Data(repeating: 7, count: AttachmentCipher.chunkSize + 5),
            recipientDevice: device,
            fileID: fileID(2)
        )
        var chunks = encrypted.chunks
        chunks[1][chunks[1].count - 1] ^= 0x01
        XCTAssertThrowsError(
            try AttachmentCipher.decrypt(
                EncryptedAttachment(manifest: encrypted.manifest, chunks: chunks),
                recipientDevice: device
            )
        )
    }

    func testAADBindsFileIDAndRecipient() throws {
        let encrypted = try AttachmentCipher.encrypt(
            Data("secret".utf8),
            recipientDevice: device,
            fileID: fileID(3)
        )
        let changed = AttachmentManifest(
            fileId: fileID(4),
            key: encrypted.manifest.key,
            sha256: encrypted.manifest.sha256,
            plaintextSize: encrypted.manifest.plaintextSize,
            chunkCount: encrypted.manifest.chunkCount,
            recipientDevice: device,
            fileName: nil,
            mimeType: nil
        )
        XCTAssertThrowsError(
            try AttachmentCipher.decrypt(
                EncryptedAttachment(manifest: changed, chunks: encrypted.chunks),
                recipientDevice: device
            )
        )
        XCTAssertThrowsError(
            try AttachmentCipher.decrypt(encrypted, recipientDevice: "device-2")
        )
    }

    func testTamperedManifestKeyFailsAuthentication() throws {
        let encrypted = try AttachmentCipher.encrypt(
            Data("secret".utf8),
            recipientDevice: device,
            fileID: fileID(5)
        )
        var key = encrypted.manifest.key
        key[0] ^= 0x01
        let changed = AttachmentManifest(
            fileId: encrypted.manifest.fileId,
            key: key,
            sha256: encrypted.manifest.sha256,
            plaintextSize: encrypted.manifest.plaintextSize,
            chunkCount: encrypted.manifest.chunkCount,
            recipientDevice: device,
            fileName: nil,
            mimeType: nil
        )
        XCTAssertThrowsError(
            try AttachmentCipher.decrypt(
                EncryptedAttachment(manifest: changed, chunks: encrypted.chunks),
                recipientDevice: device
            )
        )
    }

    /// Vector produced with Node.js AES-256-GCM using the same binary AAD as
    /// Android and docs/crypto-spec.md. A successful decrypt here proves the
    /// iOS chunk layout/AAD interoperates with the other implementation.
    func testCrossPlatformVectorDecrypts() throws {
        let key = try Base64URL.decode("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
        let fileId = try Base64URL.decode("EBESExQVFhcYGRobHB0eHw")
        let sha256 = try Base64URL.decode("39jaY5caVMm8p11bskGEnnc3tXXSR7Fo0oxH1iaX3KQ")
        let chunk = try Base64URL.decode("AaChoqOkpaanqKmqq459EEEq5mPLFgTku2ofrqpFwYC4CPjIqmpQAj6aGc1d")
        let manifest = AttachmentManifest(
            fileId: fileId,
            key: key,
            sha256: sha256,
            plaintextSize: 16,
            chunkCount: 1,
            recipientDevice: "device-1",
            fileName: nil,
            mimeType: nil
        )
        let decrypted = try AttachmentCipher.decrypt(
            EncryptedAttachment(manifest: manifest, chunks: [chunk]),
            recipientDevice: "device-1"
        )
        XCTAssertEqual(decrypted, Data("hello-attachment".utf8))
    }
}
