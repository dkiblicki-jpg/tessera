import Foundation

public enum RelayWakeMessage: Equatable, Sendable {
    case connected
    case wake
    case unknown

    public init(text: String) {
        guard let data = text.data(using: .utf8),
              let parsed = try? JSONSerialization.jsonObject(with: data),
              let object = parsed as? [String: Any],
              let type = object["type"] as? String else {
            self = .unknown
            return
        }
        switch type {
        case "connected": self = .connected
        case "wake": self = .wake
        default: self = .unknown
        }
    }
}

/// Best-effort DPoP WebSocket wake consumer. The socket carries only
/// `{"type":"connected"}` and `{"type":"wake"}`; content is always pulled via
/// `RelayClient`. Lifetime is bounded by the access token and the client
/// reconnects with a fresh token/DPoP proof after failure. Pull remains the
/// delivery guarantee.
public final class RelayWakeClient {
    private let baseURL: URL
    private let session: URLSession
    private let dpopKey: DPoPKey
    private let tokenProvider: RelayTokenProvider
    private let onWake: () -> Void
    private let onError: (Error) -> Void
    private var loopTask: Task<Void, Never>?
    private var webSocket: URLSessionWebSocketTask?
    private var lock = NSLock()

    public init(
        baseURL: URL,
        session: URLSession,
        dpopKey: DPoPKey,
        tokenProvider: RelayTokenProvider,
        onWake: @escaping () -> Void,
        onError: @escaping (Error) -> Void = { _ in }
    ) {
        self.baseURL = baseURL
        self.session = session
        self.dpopKey = dpopKey
        self.tokenProvider = tokenProvider
        self.onWake = onWake
        self.onError = onError
    }

    public func start() {
        lock.lock()
        let existing = loopTask
        lock.unlock()
        if existing != nil { return }
        let task = Task { [weak self] in
            guard let self else { return }
            await self.runLoop()
        }
        lock.lock()
        loopTask = task
        lock.unlock()
    }

    public func stop() {
        lock.lock()
        loopTask?.cancel()
        loopTask = nil
        webSocket?.cancel(with: .goingAway, reason: nil)
        webSocket = nil
        lock.unlock()
    }

    private func runLoop() async {
        var backoffSeconds: UInt64 = 1
        while !Task.isCancelled {
            do {
                try await connectOnce()
                backoffSeconds = 1
            } catch {
                if !Task.isCancelled {
                    onError(error)
                    backoffSeconds = min(backoffSeconds * 2, 60)
                }
            }
            if Task.isCancelled { break }
            try? await Task.sleep(nanoseconds: backoffSeconds * 1_000_000_000)
        }
    }

    private func connectOnce() async throws {
        let httpsURL = baseURL.appendingPathComponent("v1/relay/ws")
        var components = URLComponents(url: httpsURL, resolvingAgainstBaseURL: false)
        components?.scheme = "wss"
        guard let wsURL = components?.url else {
            throw TesseraError.invalidConfiguration("invalid relay WebSocket URL")
        }
        let token = try await tokenProvider.accessToken()
        let proof = try DPoPProof.create(
            method: "GET",
            url: httpsURL,
            accessToken: token,
            key: dpopKey
        )
        var request = URLRequest(url: wsURL)
        request.setValue("DPoP \(token)", forHTTPHeaderField: "Authorization")
        request.setValue(proof, forHTTPHeaderField: "DPoP")
        let socket = session.webSocketTask(with: request)
        lock.lock()
        webSocket = socket
        lock.unlock()
        socket.resume()
        defer {
            socket.cancel(with: .goingAway, reason: nil)
            lock.lock()
            if webSocket === socket { webSocket = nil }
            lock.unlock()
        }
        while !Task.isCancelled {
            let message = try await socket.receive()
            guard case .string(let text) = message else { continue }
            if RelayWakeMessage(text: text) == .wake {
                onWake()
            }
        }
    }
}
