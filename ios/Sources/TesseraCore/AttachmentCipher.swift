import CryptoKit
import Foundation

/// Attachment manifest. `key`, `fileId` and `sha256` travel only inside the
/// already end-to-end-encrypted Signal message, never to the relay or push
/// service. The layout and AAD match the Android implementation and
/// docs/crypto-spec.md.
public struct AttachmentManifest: Codable, Sendable {
    public let version: Int
    public let fileId: Data
    public let key: Data
    public let sha256: Data
    public let plaintextSize: Int
    public let chunkCount: Int
    public let chunkSize: Int
    public let recipientDevice: String
    public let fileName: String?
    public let mimeType: String?

    public init(
        version: Int = AttachmentCipher.version,
        fileId: Data,
        key: Data,
        sha256: Data,
        plaintextSize: Int,
        chunkCount: Int,
        chunkSize: Int = AttachmentCipher.chunkSize,
        recipientDevice: String,
        fileName: String?,
        mimeType: String?
    ) {
        self.version = version
        self.fileId = fileId
        self.key = key
        self.sha256 = sha256
        self.plaintextSize = plaintextSize
        self.chunkCount = chunkCount
        self.chunkSize = chunkSize
        self.recipientDevice = recipientDevice
        self.fileName = fileName
        self.mimeType = mimeType
    }
}

public struct EncryptedAttachment: Sendable {
    public let manifest: AttachmentManifest
    /// Each chunk is `version || nonce(12) || AES-GCM ciphertext+tag`.
    public let chunks: [Data]

    public init(manifest: AttachmentManifest, chunks: [Data]) {
        self.manifest = manifest
        self.chunks = chunks
    }
}

/// Chunked AES-256-GCM attachment encryption, 256 KiB per chunk. The AAD is
/// the Android/spec binary layout:
/// `"tessera.attachment.v1" || u32(fileId.len) || fileId ||
///  u32(owner.len) || owner || u32(chunkCount) || u32(index)`.
public enum AttachmentCipher {
    public static let chunkSize = 256 * 1024
    public static let maxFileBytes = 25 * 1024 * 1024
    public static let fileKeyBytes = 32
    public static let fileIdBytes = 16
    public static let nonceBytes = 12
    public static let version = 1

    public static func encrypt(
        _ plaintext: Data,
        recipientDevice: String,
        fileID: Data = randomBytes(fileIdBytes),
        fileName: String? = nil,
        mimeType: String? = nil
    ) throws -> EncryptedAttachment {
        guard plaintext.count <= maxFileBytes else {
            throw TesseraError.invalidInput("attachment exceeds max file size")
        }
        guard fileID.count == fileIdBytes else {
            throw TesseraError.invalidInput("fileId must be 16 bytes")
        }
        guard !recipientDevice.isEmpty else {
            throw TesseraError.invalidInput("recipient device is empty")
        }
        let key = randomBytes(fileKeyBytes)
        let count = chunkCount(for: plaintext.count)
        let owner = Data(recipientDevice.utf8)
        var chunks: [Data] = []
        chunks.reserveCapacity(count)
        for index in 0..<count {
            let from = index * chunkSize
            let to = min(from + chunkSize, plaintext.count)
            let part = plaintext.subdata(in: from..<to)
            let aad = associatedData(
                fileId: fileID,
                ownerDevice: owner,
                index: index,
                chunkCount: count
            )
            let sealed = try AES.GCM.seal(
                part,
                using: SymmetricKey(data: key),
                nonce: AES.GCM.Nonce(),
                authenticating: aad
            )
            guard let combined = sealed.combined else {
                throw TesseraError.cryptography("AES-GCM combined unavailable")
            }
            var chunk = Data([UInt8(version)])
            chunk.append(combined)
            chunks.append(chunk)
        }
        let manifest = AttachmentManifest(
            fileId: fileID,
            key: key,
            sha256: Data(SHA256.hash(data: plaintext)),
            plaintextSize: plaintext.count,
            chunkCount: count,
            recipientDevice: recipientDevice,
            fileName: fileName,
            mimeType: mimeType
        )
        return EncryptedAttachment(manifest: manifest, chunks: chunks)
    }

    public static func decrypt(
        _ encrypted: EncryptedAttachment,
        recipientDevice: String
    ) throws -> Data {
        let manifest = encrypted.manifest
        guard manifest.version == version else {
            throw TesseraError.cryptography("unsupported attachment version")
        }
        guard manifest.key.count == fileKeyBytes else {
            throw TesseraError.invalidInput("invalid file key")
        }
        guard manifest.fileId.count == fileIdBytes else {
            throw TesseraError.cryptography("invalid file id")
        }
        guard manifest.sha256.count == 32 else {
            throw TesseraError.cryptography("invalid file digest")
        }
        guard manifest.chunkSize == chunkSize else {
            throw TesseraError.cryptography("unexpected attachment chunk size")
        }
        guard manifest.recipientDevice == recipientDevice else {
            throw TesseraError.cryptography("attachment is addressed to another device")
        }
        guard manifest.plaintextSize >= 0, manifest.plaintextSize <= maxFileBytes else {
            throw TesseraError.invalidInput("invalid attachment size")
        }
        guard manifest.chunkCount == chunkCount(for: manifest.plaintextSize) else {
            throw TesseraError.cryptography("invalid chunk count")
        }
        guard encrypted.chunks.count == manifest.chunkCount else {
            throw TesseraError.cryptography("missing or extra chunks")
        }
        let owner = Data(recipientDevice.utf8)
        let key = SymmetricKey(data: manifest.key)
        var output = Data()
        output.reserveCapacity(manifest.plaintextSize)
        for index in 0..<manifest.chunkCount {
            let aad = associatedData(
                fileId: manifest.fileId,
                ownerDevice: owner,
                index: index,
                chunkCount: manifest.chunkCount
            )
            let part = try decryptChunk(
                encrypted.chunks[index],
                key: key,
                aad: aad
            )
            output.append(part)
        }
        guard output.count == manifest.plaintextSize else {
            throw TesseraError.cryptography("attachment plaintext size mismatch")
        }
        guard Data(SHA256.hash(data: output)) == manifest.sha256 else {
            throw TesseraError.cryptography("attachment SHA-256 mismatch")
        }
        return output
    }

    public static func chunkCount(for size: Int) -> Int {
        size == 0 ? 0 : (size + chunkSize - 1) / chunkSize
    }

    public static func associatedData(
        fileId: Data,
        ownerDevice: Data,
        index: Int,
        chunkCount: Int
    ) -> Data {
        var data = Data("tessera.attachment.v1".utf8)
        appendUInt32(UInt32(fileId.count), to: &data)
        data.append(fileId)
        appendUInt32(UInt32(ownerDevice.count), to: &data)
        data.append(ownerDevice)
        appendUInt32(UInt32(chunkCount), to: &data)
        appendUInt32(UInt32(index), to: &data)
        return data
    }

    private static func decryptChunk(
        _ chunk: Data,
        key: SymmetricKey,
        aad: Data
    ) throws -> Data {
        guard chunk.count >= 1 + nonceBytes + 16 else {
            throw TesseraError.cryptography("truncated attachment chunk")
        }
        guard chunk[chunk.startIndex] == UInt8(version) else {
            throw TesseraError.cryptography("unsupported chunk version")
        }
        let combined = chunk.dropFirst()
        let box: AES.GCM.SealedBox
        do {
            box = try AES.GCM.SealedBox(combined: combined)
        } catch {
            throw TesseraError.cryptography("invalid attachment chunk")
        }
        do {
            return try AES.GCM.open(box, using: key, authenticating: aad)
        } catch {
            throw TesseraError.cryptography("attachment chunk authentication failed")
        }
    }

    private static func appendUInt32(_ value: UInt32, to data: inout Data) {
        var bigEndian = value.bigEndian
        withUnsafeBytes(of: &bigEndian) { data.append(contentsOf: $0) }
    }

    private static func randomBytes(_ count: Int) -> Data {
        Data((0..<count).map { _ in UInt8.random(in: 0...255) })
    }
}
