import CryptoKit
import Foundation
import XCTest
@testable import TesseraCore

final class StubURLProtocol: URLProtocol {
    static var handler: ((URLRequest) throws -> (HTTPURLResponse, Data))?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let handler = StubURLProtocol.handler else {
            client?.urlProtocol(self, didFailWithError: TestError.stub)
            return
        }
        do {
            let (response, data) = try handler(request)
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}

final class RelayClientTests: XCTestCase {
    private func makeClient() throws -> (RelayClient, DPoPKey) {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [StubURLProtocol.self]
        let session = URLSession(configuration: configuration)
        let key = DPoPKey(softwareKey: P256.Signing.PrivateKey())
        let client = try RelayClient(
            baseURL: URL(string: "https://relay.example")!,
            session: session,
            dpopKey: key,
            tokenProvider: StubTokenProvider()
        )
        return (client, key)
    }

    override func tearDown() {
        StubURLProtocol.handler = nil
        super.tearDown()
    }

    func testUploadUsesDPoPAndBase64URL() async throws {
        let (client, _) = try makeClient()
        let id = UUID().uuidString
        let recipient = Base64URL.encode(Data(repeating: 1, count: 16))
        let ciphertext = Data([0, 1, 2, 3, 4])
        var captured: URLRequest?
        StubURLProtocol.handler = { request in
            captured = request
            let body = """
            {"envelope_id":"\(id)","created_at":"2026-01-01T00:00:00.000Z","expires_at":"2026-01-08T00:00:00.000Z"}
            """
            return (
                HTTPURLResponse(url: request.url!, statusCode: 201, httpVersion: "HTTP/2", headerFields: nil)!,
                Data(body.utf8)
            )
        }

        let receipt = try await client.upload(
            id: id,
            recipientRoutingID: recipient,
            ciphertext: ciphertext,
            ttlSeconds: 604_800
        )
        XCTAssertEqual(receipt.envelopeID, id)
        let request = try XCTUnwrap(captured)
        XCTAssertEqual(request.httpMethod, "POST")
        XCTAssertTrue(request.value(forHTTPHeaderField: "Authorization")?.hasPrefix("DPoP ") == true)
        let proof = try XCTUnwrap(request.value(forHTTPHeaderField: "DPoP"))
        XCTAssertEqual(proof.split(separator: ".").count, 3)
        XCTAssertEqual(request.value(forHTTPHeaderField: "Content-Type"), "application/json")
        let body = try XCTUnwrap(request.httpBody)
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: body) as? [String: Any])
        XCTAssertEqual(json["id"] as? String, id)
        XCTAssertEqual(json["recipient_routing_id"] as? String, recipient)
        XCTAssertEqual(json["ciphertext"] as? String, Base64URL.encode(ciphertext))
        XCTAssertEqual(json["ttl_seconds"] as? Int, 604_800)
    }

    func testPullAndAck() async throws {
        let (client, _) = try makeClient()
        let envelopeID = UUID().uuidString
        let ciphertext = Data([9, 8, 7])
        StubURLProtocol.handler = { request in
            if request.url!.path.hasSuffix("/ack") {
                return (
                    HTTPURLResponse(url: request.url!, statusCode: 204, httpVersion: "HTTP/2", headerFields: nil)!,
                    Data()
                )
            }
            let body = """
            {"items":[{"id":"\(envelopeID)","ciphertext":"\(Base64URL.encode(ciphertext))","size":3,"created_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-08T00:00:00Z"}]}
            """
            return (
                HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/2", headerFields: nil)!,
                Data(body.utf8)
            )
        }
        let envelopes = try await client.pull(limit: 2)
        XCTAssertEqual(envelopes.count, 1)
        XCTAssertEqual(envelopes[0].ciphertext, ciphertext)
        try await client.ack(envelopeID: envelopeID)
    }

    func testRejectsPlainHTTP() {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [StubURLProtocol.self]
        let session = URLSession(configuration: configuration)
        let key = DPoPKey(softwareKey: P256.Signing.PrivateKey())
        XCTAssertThrowsError(try RelayClient(
            baseURL: URL(string: "http://relay.example")!,
            session: session,
            dpopKey: key,
            tokenProvider: StubTokenProvider()
        ))
    }
}
