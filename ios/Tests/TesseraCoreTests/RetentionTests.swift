import Foundation
import XCTest
@testable import TesseraCore

final class RetentionTests: XCTestCase {
    func testSevenDayBoundary() {
        let policy = RetentionPolicy.sevenDays
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        XCTAssertEqual(policy.expiresAt(receivedAt: now), now.addingTimeInterval(7 * 24 * 60 * 60))
        XCTAssertTrue(policy.shouldPurge(createdAt: now.addingTimeInterval(-7 * 24 * 60 * 60), now: now))
        XCTAssertFalse(policy.shouldPurge(createdAt: now.addingTimeInterval(-7 * 24 * 60 * 60 + 1), now: now))
        XCTAssertTrue(policy.isExpired(expiresAt: now, now: now))
        XCTAssertFalse(policy.isExpired(expiresAt: now.addingTimeInterval(1), now: now))
    }

    func testLocalMessageUsesPolicyAndCannotExceedSevenDays() {
        let received = Date(timeIntervalSince1970: 1_700_000_000)
        let message = LocalMessage(
            id: "m1",
            conversationID: "c1",
            direction: .incoming,
            body: Data("hello".utf8),
            receivedAt: received
        )
        XCTAssertEqual(message.expiresAt, received.addingTimeInterval(RetentionPolicy.sevenDays))
    }
}
