import Foundation
import XCTest
@testable import TesseraCore

final class RelayWakeClientTests: XCTestCase {
    func testWakeMessageParsing() {
        XCTAssertEqual(RelayWakeMessage(text: "{\"type\":\"connected\"}"), .connected)
        XCTAssertEqual(RelayWakeMessage(text: "{\"type\":\"wake\"}"), .wake)
        XCTAssertEqual(RelayWakeMessage(text: "{\"type\":\"other\"}"), .unknown)
        XCTAssertEqual(RelayWakeMessage(text: "not-json"), .unknown)
        XCTAssertEqual(RelayWakeMessage(text: "{\"type\":\"wake\",\"content\":\"x\"}"), .wake)
    }
}
