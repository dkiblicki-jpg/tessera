import XCTest
@testable import TesseraApp

final class ReportAbuseTests: XCTestCase {
    func testBuildsPrefilledMailtoWithoutAutomaticContent() throws {
        let url = try XCTUnwrap(
            ReportAbuse.mailtoURL(
                supportEmail: "support@example.test",
                routingID: "AAAAAAAAAAAAAAAAAAAAAA",
                appVersion: "0.1.0"
            )
        )
        let text = url.absoluteString
        XCTAssertTrue(text.hasPrefix("mailto:support@example.test?"))
        XCTAssertTrue(text.contains("Tessera%20abuse%20report"))
        XCTAssertTrue(text.contains("AAAAAAAAAAAAAAAAAAAAAA"))
        XCTAssertTrue(text.contains("0.1.0"))
        XCTAssertTrue(text.contains("ios"))
        XCTAssertFalse(text.contains("secret-message"))
    }
}
