import Foundation

public enum LocalBlobCategory: String, Sendable {
    case attachment
    case thumbnail
    case cache
}

/// Stores already-encrypted blob bytes in device-only files. The same seven
/// day retention applies to attachments, thumbnails and cache. Files are
/// excluded from iCloud backup and use Complete File Protection.
public final class LocalAttachmentStore {
    public let root: URL
    public let policy: RetentionPolicy

    public init(root: URL, policy: RetentionPolicy = .init()) throws {
        self.root = root
        self.policy = policy
        let manager = FileManager.default
        try manager.createDirectory(
            at: root,
            withIntermediateDirectories: true,
            attributes: [.protectionKey: FileProtectionType.complete]
        )
        var rootURL = root
        var excluded = URLResourceValues()
        excluded.isExcludedFromBackup = true
        try rootURL.setResourceValues(excluded)
        for category in [LocalBlobCategory.attachment, .thumbnail, .cache] {
            let directory = root.appendingPathComponent(category.rawValue, isDirectory: true)
            try manager.createDirectory(
                at: directory,
                withIntermediateDirectories: true,
                attributes: [.protectionKey: FileProtectionType.complete]
            )
            var directoryURL = directory
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try directoryURL.setResourceValues(values)
        }
    }

    public func write(_ data: Data, category: LocalBlobCategory, id: String) throws {
        let url = try fileURL(category: category, id: id)
        try data.write(to: url, options: [.atomic, .completeFileProtection])
        var resourceURL = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try resourceURL.setResourceValues(values)
    }

    public func read(category: LocalBlobCategory, id: String) throws -> Data? {
        let url = try fileURL(category: category, id: id)
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        return try Data(contentsOf: url)
    }

    public func delete(category: LocalBlobCategory, id: String) throws {
        let url = try fileURL(category: category, id: id)
        if FileManager.default.fileExists(atPath: url.path) {
            try FileManager.default.removeItem(at: url)
        }
    }

    /// Removes blobs whose content modification date is at or before the
    /// policy cutoff. Returns the number of removed files.
    @discardableResult
    public func purgeExpired(now: Date = Date()) throws -> Int {
        let cutoff = policy.cutoff(now: now)
        let keys: [URLResourceKey] = [.contentModificationDateKey, .isRegularFileKey]
        guard let enumerator = FileManager.default.enumerator(
            at: root,
            includingPropertiesForKeys: keys,
            options: [.skipsHiddenFiles]
        ) else {
            return 0
        }
        var removed = 0
        for case let url as URL in enumerator {
            let values = try url.resourceValues(forKeys: Set(keys))
            guard values.isRegularFile == true else { continue }
            guard let modified = values.contentModificationDate, modified <= cutoff else { continue }
            try FileManager.default.removeItem(at: url)
            removed += 1
        }
        return removed
    }

    @discardableResult
    public func removeAll() throws -> Int {
        let manager = FileManager.default
        var removed = 0
        for category in [LocalBlobCategory.attachment, .thumbnail, .cache] {
            let directory = root.appendingPathComponent(category.rawValue, isDirectory: true)
            if let files = try? manager.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil) {
                for file in files {
                    try manager.removeItem(at: file)
                    removed += 1
                }
            }
        }
        return removed
    }

    private func fileURL(category: LocalBlobCategory, id: String) throws -> URL {
        guard !id.isEmpty, id.count <= 128,
              id.rangeOfCharacter(from: CharacterSet(charactersIn: "/\\")) == nil,
              id != ".", id != ".." else {
            throw TesseraError.invalidInput("invalid local blob id")
        }
        return root.appendingPathComponent(category.rawValue, isDirectory: true)
            .appendingPathComponent(id, isDirectory: false)
    }
}
