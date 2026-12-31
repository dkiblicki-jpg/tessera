import XCTest
@testable import TesseraApp

final class AppConfigTests: XCTestCase {
    private let validInfo: [String: Any] = [
        "TesseraAuthBaseURL": "https://auth.example",
        "TesseraTLSPins": "sha256/AAAA,sha256/BBBB",
        "TesseraDeviceName": "Test iPhone",
    ]

    func testValidInfoParses() throws {
        let config = try AppConfig.parse(info: validInfo)
        XCTAssertEqual(config.authBaseURL.absoluteString, "https://auth.example")
        XCTAssertEqual(config.pins, ["sha256/AAAA", "sha256/BBBB"])
        XCTAssertEqual(config.deviceName, "Test iPhone")
    }

    func testRejectsHTTPAndMissingURL() {
        var http = validInfo
        http["TesseraAuthBaseURL"] = "http://auth.example"
        XCTAssertThrowsError(try AppConfig.parse(info: http))
        XCTAssertThrowsError(try AppConfig.parse(info: [:]))
    }

    func testRejectsPinCountAndMalformedPins() {
        var onePin = validInfo
        onePin["TesseraTLSPins"] = "sha256/AAAA"
        XCTAssertThrowsError(try AppConfig.parse(info: onePin))
        var malformed = validInfo
        malformed["TesseraTLSPins"] = "AAAA,BBBB"
        XCTAssertThrowsError(try AppConfig.parse(info: malformed))
    }
}
