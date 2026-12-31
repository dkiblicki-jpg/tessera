import Foundation
import XCTest
@testable import TesseraCore

final class PushNotificationCoordinatorTests: XCTestCase {
    func testAPNsTokenHexEncoding() {
        XCTAssertEqual(APNsTokenFormatter.hex(Data()), "")
        XCTAssertEqual(APNsTokenFormatter.hex(Data([0x00, 0x0a, 0xff, 0x10])), "000aff10")
        XCTAssertEqual(APNsTokenFormatter.hex(Data([0xde, 0xad, 0xbe, 0xef])), "deadbeef")
    }
}
