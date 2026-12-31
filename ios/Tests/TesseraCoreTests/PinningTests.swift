import Foundation
import XCTest
@testable import TesseraCore

final class PinningTests: XCTestCase {
    func testP256SPKIPrefix() throws {
        let external = Data([0x04]) + Data(repeating: 0x11, count: 64)
        let spki = try SPKI.ecdsaP256(external)
        XCTAssertEqual(spki.count, 91)
        XCTAssertEqual(Array(spki.prefix(3)), [0x30, 0x59, 0x30])
    }

    func testRejectsNonP256Key() {
        XCTAssertThrowsError(try SPKI.ecdsaP256(Data([0x30, 0x82])))
    }

    func testRequiresTwoPins() {
        XCTAssertThrowsError(try RelayURLSessionDelegate(pins: ["AAAA"]))
        XCTAssertThrowsError(try RelayURLSessionDelegate(pins: [
            Data(repeating: 1, count: 32).base64EncodedString(),
            "not-base64",
        ]))
    }
}
