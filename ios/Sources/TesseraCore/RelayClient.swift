import Foundation

public struct RelayEnvelope: Sendable, Equatable {
    public let id: String
    public let ciphertext: Data
    public let size: Int
    public let createdAt: Date
    public let expiresAt: Date
}

public struct RelayUploadReceipt: Sendable, Equatable {
    public let envelopeID: String
    public let createdAt: Date
    public let expiresAt: Date
}

private struct UploadRequest: Encodable {
    let id: String
    let recipient_routing_id: String
    let ciphertext: String
    let ttl_seconds: Int
}

private struct UploadResponse: Decodable {
    let envelope_id: String
    let created_at: String
    let expires_at: String
}

private struct PullResponse: Decodable {
    let items: [PullItem]
}

private struct PullItem: Decodable {
    let id: String
    let ciphertext: String
    let size: Int
    let created_at: String
    let expires_at: String
}

private struct ErrorResponse: Decodable {
    let error: String?
}

private enum RelayDates {
    static func parse(_ value: String) -> Date? {
        let withFraction = ISO8601DateFormatter()
        withFraction.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = withFraction.date(from: value) { return date }
        let withoutFraction = ISO8601DateFormatter()
        withoutFraction.formatOptions = [.withInternetDateTime]
        return withoutFraction.date(from: value)
    }
}

/// Authenticated relay HTTP client. It sends opaque ciphertexts, never parses
/// them, and never logs tokens, ciphertexts or routing ids. Production must use
/// an HTTPS base URL and a session from `RelayURLSessionFactory` (TLS 1.3, two
/// SPKI pins, redirects disabled).
public protocol RelayEnvelopeTransport {
    func upload(
        id: String,
        recipientRoutingID: String,
        ciphertext: Data,
        ttlSeconds: Int
    ) async throws -> RelayUploadReceipt
    func pull(limit: Int) async throws -> [RelayEnvelope]
    func ack(envelopeID: String) async throws
}

public final class RelayClient: RelayEnvelopeTransport {
    public let baseURL: URL
    private let session: URLSession
    private let dpopKey: DPoPKey
    private let tokenProvider: RelayTokenProvider

    public init(baseURL: URL,
                session: URLSession,
                dpopKey: DPoPKey,
                tokenProvider: RelayTokenProvider) throws {
        guard baseURL.scheme?.lowercased() == "https" else {
            throw TesseraError.invalidConfiguration("relay must use HTTPS")
        }
        guard baseURL.user == nil, baseURL.password == nil else {
            throw TesseraError.invalidConfiguration("relay URL must not contain credentials")
        }
        self.baseURL = baseURL
        self.session = session
        self.dpopKey = dpopKey
        self.tokenProvider = tokenProvider
    }

    /// Builds a best-effort DPoP WebSocket wake client sharing the pinned
    /// session, DPoP key and refreshing token provider. Content is never sent
    /// over this socket; `onWake` should trigger `pull`.
    public func makeWakeClient(
        onWake: @escaping () -> Void,
        onError: @escaping (Error) -> Void = { _ in }
    ) -> RelayWakeClient {
        RelayWakeClient(
            baseURL: baseURL,
            session: session,
            dpopKey: dpopKey,
            tokenProvider: tokenProvider,
            onWake: onWake,
            onError: onError
        )
    }

    public func upload(id: String = UUID().uuidString,
                       recipientRoutingID: String,
                       ciphertext: Data,
                       ttlSeconds: Int = 7 * 24 * 60 * 60) async throws -> RelayUploadReceipt {
        guard UUID(uuidString: id) != nil else {
            throw TesseraError.invalidInput("envelope id must be a UUID")
        }
        guard ttlSeconds >= 60, ttlSeconds <= 7 * 24 * 60 * 60 else {
            throw TesseraError.invalidInput("TTL must be 60..604800 seconds")
        }
        let body = UploadRequest(
            id: id,
            recipient_routing_id: recipientRoutingID,
            ciphertext: Base64URL.encode(ciphertext),
            ttl_seconds: ttlSeconds
        )
        let url = baseURL.appendingPathComponent("v1/relay/envelopes")
        var request = try await authenticatedRequest(method: "POST", url: url)
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(body)
        let (data, response) = try await session.data(for: request)
        try ensureSuccess(response, data: data, allowed: [200, 201])
        let decoded: UploadResponse = try decode(UploadResponse.self, from: data)
        guard let createdAt = RelayDates.parse(decoded.created_at),
              let expiresAt = RelayDates.parse(decoded.expires_at) else {
            throw TesseraError.relay("invalid upload timestamps")
        }
        return RelayUploadReceipt(
            envelopeID: decoded.envelope_id,
            createdAt: createdAt,
            expiresAt: expiresAt
        )
    }

    public func pull(limit: Int = 50) async throws -> [RelayEnvelope] {
        guard limit >= 1, limit <= 100 else {
            throw TesseraError.invalidInput("pull limit must be 1..100")
        }
        var components = URLComponents(
            url: baseURL.appendingPathComponent("v1/relay/envelopes"),
            resolvingAgainstBaseURL: false
        )
        components?.queryItems = [URLQueryItem(name: "limit", value: String(limit))]
        guard let url = components?.url else {
            throw TesseraError.invalidConfiguration("invalid relay pull URL")
        }
        let request = try await authenticatedRequest(method: "GET", url: url)
        let (data, response) = try await session.data(for: request)
        try ensureSuccess(response, data: data, allowed: [200])
        let decoded: PullResponse = try decode(PullResponse.self, from: data)
        return try decoded.items.map { item in
            guard let createdAt = RelayDates.parse(item.created_at),
                  let expiresAt = RelayDates.parse(item.expires_at) else {
                throw TesseraError.relay("invalid pull timestamps")
            }
            guard let ciphertext = try? Base64URL.decode(item.ciphertext) else {
                throw TesseraError.relay("invalid ciphertext encoding")
            }
            return RelayEnvelope(
                id: item.id,
                ciphertext: ciphertext,
                size: item.size,
                createdAt: createdAt,
                expiresAt: expiresAt
            )
        }
    }

    public func ack(envelopeID: String) async throws {
        guard UUID(uuidString: envelopeID) != nil else {
            throw TesseraError.invalidInput("envelope id must be a UUID")
        }
        let url = baseURL.appendingPathComponent("v1/relay/envelopes/\(envelopeID)/ack")
        let request = try await authenticatedRequest(method: "POST", url: url)
        let (data, response) = try await session.data(for: request)
        try ensureSuccess(response, data: data, allowed: [204])
    }

    private func authenticatedRequest(method: String, url: URL) async throws -> URLRequest {
        let token = try await tokenProvider.accessToken()
        let proof = try DPoPProof.create(
            method: method,
            url: url,
            accessToken: token,
            key: dpopKey
        )
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.setValue("DPoP \(token)", forHTTPHeaderField: "Authorization")
        request.setValue(proof, forHTTPHeaderField: "DPoP")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        request.timeoutInterval = 15
        return request
    }

    private func ensureSuccess(_ response: URLResponse, data: Data, allowed: Set<Int>) throws {
        guard let http = response as? HTTPURLResponse else {
            throw TesseraError.relay("non-HTTP response")
        }
        guard allowed.contains(http.statusCode) else {
            var code = "unknown"
            if let decoded = try? JSONDecoder().decode(ErrorResponse.self, from: data),
               let serverCode = decoded.error {
                code = serverCode
            }
            throw TesseraError.relay("relay HTTP \(http.statusCode): \(code)")
        }
    }

    private func decode<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        do {
            return try JSONDecoder().decode(type, from: data)
        } catch {
            throw TesseraError.relay("invalid relay response")
        }
    }
}
