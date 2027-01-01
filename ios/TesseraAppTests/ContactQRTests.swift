import XCTest
@testable import TesseraApp

final class ContactQRTests: XCTestCase {
    func testPayloadRoundTrips() {
        let routingId = "AAAAAAAAAAAAAAAAAAAAAA"
        XCTAssertEqual(
            ContactQR.parse(String(decoding: ContactQR.payload(routingId: routingId), as: UTF8.self)),
            routingId
        )
        XCTAssertEqual(
            String(decoding: ContactQR.payload(routingId: routingId), as: UTF8.self),
            "tessera://contact/AAAAAAAAAAAAAAAAAAAAAA"
        )
    }

    func testManualRoutingIdAndEmptyInput() {
        XCTAssertEqual(
            ContactQR.parse("  BBBBBBBBBBBBBBBBBBBBBB  "),
            "BBBBBBBBBBBBBBBBBBBBBB"
        )
        XCTAssertNil(ContactQR.parse("   "))
        XCTAssertNil(ContactQR.parse("tessera://contact/"))
    }

    func testNonContactURLPassesThroughAsManualInput() {
        XCTAssertEqual(
            ContactQR.parse("https://example.invalid/value"),
            "https://example.invalid/value"
        )
    }
}
