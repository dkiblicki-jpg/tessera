import Foundation

public struct LocalContact: Sendable, Equatable {
    public let accountId: String
    public let routingId: String
    public let deviceUuid: String
    public let signalDeviceId: Int
    public let displayName: String?
    public let otherDevices: [ChatPeer]
    public let verifiedSafetyNumber: String?
    public let verifiedAt: Date?

    public init(
        accountId: String,
        routingId: String,
        deviceUuid: String,
        signalDeviceId: Int,
        displayName: String?,
        otherDevices: [ChatPeer],
        verifiedSafetyNumber: String? = nil,
        verifiedAt: Date? = nil
    ) {
        self.accountId = accountId
        self.routingId = routingId
        self.deviceUuid = deviceUuid
        self.signalDeviceId = signalDeviceId
        self.displayName = displayName
        self.otherDevices = otherDevices
        self.verifiedSafetyNumber = verifiedSafetyNumber
        self.verifiedAt = verifiedAt
    }

    public func toPeer() -> ChatPeer {
        ChatPeer(
            accountId: accountId,
            deviceUuid: deviceUuid,
            signalDeviceId: signalDeviceId,
            routingId: routingId,
            otherDevices: otherDevices
        )
    }
}

/// Local-only manual contact book (QR/invite routing ids). Names and routing
/// ids stay inside SQLCipher and are never uploaded. Contact discovery remains
/// disabled (DEV-002); no raw address book is read.
public final class LocalContacts {
    private let database: SQLCipherDatabase
    private let now: () -> Date

    public init(database: SQLCipherDatabase, now: @escaping () -> Date = Date.init) throws {
        self.database = database
        self.now = now
        try database.execute("""
            CREATE TABLE IF NOT EXISTS local_contacts (
                account_id TEXT PRIMARY KEY NOT NULL,
                routing_id TEXT NOT NULL,
                device_uuid TEXT NOT NULL,
                signal_device_id INTEGER NOT NULL,
                display_name TEXT,
                other_devices TEXT NOT NULL DEFAULT '[]',
                verified_safety_number TEXT,
                verified_at REAL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )
            """)
        // Existing databases created before safety-number verification.
        try? database.execute("ALTER TABLE local_contacts ADD COLUMN verified_safety_number TEXT")
        try? database.execute("ALTER TABLE local_contacts ADD COLUMN verified_at REAL")
        try database.execute("""
            CREATE TABLE IF NOT EXISTS local_blocks (
                account_id TEXT PRIMARY KEY NOT NULL,
                blocked_at REAL NOT NULL
            )
            """)
    }

    public func upsert(peer: ChatPeer, displayName: String? = nil) throws {
        let name = displayName?.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalized = name?.isEmpty == true ? nil : name
        let timestamp = now().timeIntervalSince1970
        let otherJSON = try otherDevicesJSON(peer.otherDevices)
        try database.execute(
            """
            INSERT INTO local_contacts
                (account_id, routing_id, device_uuid, signal_device_id,
                 display_name, other_devices, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(account_id) DO UPDATE SET
                routing_id = excluded.routing_id,
                device_uuid = excluded.device_uuid,
                signal_device_id = excluded.signal_device_id,
                display_name = COALESCE(excluded.display_name, local_contacts.display_name),
                other_devices = CASE
                    WHEN excluded.other_devices = '[]' THEN local_contacts.other_devices
                    ELSE excluded.other_devices
                END,
                updated_at = excluded.updated_at
            """,
            [
                .text(peer.accountId),
                .text(peer.routingId),
                .text(peer.deviceUuid),
                .integer(Int64(peer.signalDeviceId)),
                normalized.map(SQLCipherValue.text) ?? .null,
                .text(otherJSON),
                .real(timestamp),
                .real(timestamp),
            ]
        )
    }

    public func list() throws -> [LocalContact] {
        let rows = try database.query(
            """
            SELECT account_id, routing_id, device_uuid, signal_device_id, display_name,
                   other_devices, verified_safety_number, verified_at
            FROM local_contacts
            ORDER BY updated_at DESC, account_id ASC
            """
        )
        return try rows.map { try parse($0) }
    }

    public func get(accountId: String) throws -> LocalContact? {
        let rows = try database.query(
            """
            SELECT account_id, routing_id, device_uuid, signal_device_id, display_name,
                   other_devices, verified_safety_number, verified_at
            FROM local_contacts WHERE account_id = ?
            """,
            [.text(accountId)]
        )
        guard let row = rows.first else { return nil }
        return try parse(row)
    }

    public func remove(accountId: String) throws {
        try database.execute(
            "DELETE FROM local_blocks WHERE account_id = ?",
            [.text(accountId)]
        )
        try database.execute(
            "DELETE FROM local_contacts WHERE account_id = ?",
            [.text(accountId)]
        )
    }

    public func removeAll() throws {
        try database.execute("DELETE FROM local_blocks")
        try database.execute("DELETE FROM local_contacts")
    }

    public func block(accountId: String) throws {
        try database.execute(
            """
            INSERT INTO local_blocks (account_id, blocked_at) VALUES (?, ?)
            ON CONFLICT(account_id) DO UPDATE SET blocked_at = excluded.blocked_at
            """,
            [.text(accountId), .real(now().timeIntervalSince1970)]
        )
    }

    public func unblock(accountId: String) throws {
        try database.execute(
            "DELETE FROM local_blocks WHERE account_id = ?",
            [.text(accountId)]
        )
    }

    public func isBlocked(accountId: String) throws -> Bool {
        let rows = try database.query(
            "SELECT 1 FROM local_blocks WHERE account_id = ? LIMIT 1",
            [.text(accountId)]
        )
        return !rows.isEmpty
    }

    public func blockedAccountIDs() throws -> Set<String> {
        let rows = try database.query("SELECT account_id FROM local_blocks")
        return Set(rows.compactMap { $0["account_id"]?.textValue })
    }

    /// Persists out-of-band safety-number verification. The value is local-only
    /// and is cleared if the remote identity key later changes.
    public func markSafetyNumberVerified(
        accountId: String,
        safetyNumber: String,
        at date: Date = Date()
    ) throws {
        try database.execute(
            """
            UPDATE local_contacts
               SET verified_safety_number = ?, verified_at = ?, updated_at = ?
             WHERE account_id = ?
            """,
            [
                .text(safetyNumber),
                .real(date.timeIntervalSince1970),
                .real(date.timeIntervalSince1970),
                .text(accountId),
            ]
        )
    }

    private func parse(_ row: [String: SQLCipherValue]) throws -> LocalContact {
        guard let accountId = row["account_id"]?.textValue,
              let routingId = row["routing_id"]?.textValue,
              let deviceUuid = row["device_uuid"]?.textValue,
              let signalDeviceId = row["signal_device_id"]?.intValue,
              let otherJSON = row["other_devices"]?.textValue else {
            throw TesseraError.storage("invalid local contact")
        }
        let verifiedAt = row["verified_at"]?.realValue
        return LocalContact(
            accountId: accountId,
            routingId: routingId,
            deviceUuid: deviceUuid,
            signalDeviceId: Int(signalDeviceId),
            displayName: row["display_name"]?.textValue,
            otherDevices: try otherDevices(otherJSON),
            verifiedSafetyNumber: row["verified_safety_number"]?.textValue,
            verifiedAt: verifiedAt.map { Date(timeIntervalSince1970: $0) }
        )
    }

    private func otherDevicesJSON(_ peers: [ChatPeer]) throws -> String {
        let array = peers.map { SyncCodec.peerToJson($0) }
        let data = try JSONSerialization.data(withJSONObject: array, options: [.sortedKeys])
        guard let text = String(data: data, encoding: .utf8) else {
            throw TesseraError.storage("contact encoding failed")
        }
        return text
    }

    private func otherDevices(_ json: String) throws -> [ChatPeer] {
        guard let data = json.data(using: .utf8),
              let parsed = try? JSONSerialization.jsonObject(with: data),
              let array = parsed as? [[String: Any]] else {
            throw TesseraError.storage("invalid contact devices")
        }
        return try array.map { try SyncCodec.peerFromJson($0) }
    }
}
