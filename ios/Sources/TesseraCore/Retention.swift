import Foundation

/// Client-side retention is exactly seven days, matching the maximum relay
/// TTL. A shorter value is allowed only for tests/policy overrides; longer is
/// rejected.
public struct RetentionPolicy: Sendable, Equatable {
    public static let sevenDays: TimeInterval = 7 * 24 * 60 * 60

    public let maxAge: TimeInterval

    public init(maxAge: TimeInterval = RetentionPolicy.sevenDays) {
        precondition(maxAge > 0 && maxAge <= RetentionPolicy.sevenDays,
                     "retention must be > 0 and <= 7 days")
        self.maxAge = maxAge
    }

    public func expiresAt(receivedAt: Date) -> Date {
        return receivedAt.addingTimeInterval(maxAge)
    }

    public func isExpired(expiresAt: Date, now: Date = Date()) -> Bool {
        return expiresAt <= now
    }

    public func cutoff(now: Date = Date()) -> Date {
        return now.addingTimeInterval(-maxAge)
    }

    public func shouldPurge(createdAt: Date, now: Date = Date()) -> Bool {
        return createdAt <= cutoff(now: now)
    }
}

public enum MessageDirection: String, Codable, Sendable, Equatable {
    case incoming
    case outgoing
}

public struct LocalMessage: Codable, Sendable, Equatable {
    public let id: String
    public let conversationID: String
    public let direction: MessageDirection
    public let body: Data
    public let receivedAt: Date
    public let expiresAt: Date
    public let status: String

    public init(id: String,
                conversationID: String,
                direction: MessageDirection,
                body: Data,
                receivedAt: Date,
                policy: RetentionPolicy = .init(),
                status: String = "sent") {
        self.id = id
        self.conversationID = conversationID
        self.direction = direction
        self.body = body
        self.receivedAt = receivedAt
        self.expiresAt = policy.expiresAt(receivedAt: receivedAt)
        self.status = status
    }

    internal init(id: String,
                  conversationID: String,
                  direction: MessageDirection,
                  body: Data,
                  receivedAt: Date,
                  expiresAt: Date,
                  status: String = "sent") {
        self.id = id
        self.conversationID = conversationID
        self.direction = direction
        self.body = body
        self.status = status
        self.receivedAt = receivedAt
        self.expiresAt = expiresAt
    }
}
