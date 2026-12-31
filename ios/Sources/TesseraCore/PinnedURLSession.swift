import CryptoKit
import Foundation
import Security

/// Pinning is SPKI SHA-256 of the TLS leaf certificate. The current
/// implementation supports ECDSA P-256 leaves (expected for the Tessera edge)
/// and fails closed for any other key type. Two independent pins are required.
public final class RelayURLSessionDelegate: NSObject, URLSessionDelegate, URLSessionTaskDelegate {
    private let pins: Set<Data>

    public init(pins: [String]) throws {
        guard pins.count >= 2 else {
            throw TesseraError.invalidConfiguration("at least two SPKI pins are required")
        }
        var decoded: Set<Data> = []
        for pin in pins {
            guard let data = Data(base64Encoded: pin), data.count == 32 else {
                throw TesseraError.invalidConfiguration("invalid SPKI pin")
            }
            decoded.insert(data)
        }
        self.pins = decoded
        super.init()
    }

    public func urlSession(_ session: URLSession,
                           didReceive challenge: URLAuthenticationChallenge,
                           completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        if evaluate(trust: trust) {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }

    public func urlSession(_ session: URLSession,
                           task: URLSessionTask,
                           willPerformHTTPRedirection response: HTTPURLResponse,
                           newRequest request: URLRequest,
                           completionHandler: @escaping (URLRequest?) -> Void) {
        // No redirect fallback: a pin or TLS downgrade must not be bypassable.
        completionHandler(nil)
    }

    private func evaluate(trust: SecTrust) -> Bool {
        var trustError: CFError?
        guard SecTrustEvaluateWithError(trust, &trustError),
              let certificates = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
              let leaf = certificates.first,
              let key = SecCertificateCopyKey(leaf) else {
            return false
        }
        var keyError: Unmanaged<CFError>?
        guard let externalCF = SecKeyCopyExternalRepresentation(key, &keyError) else {
            return false
        }
        let external = externalCF as Data
        guard let spki = try? SPKI.ecdsaP256(external), spki.count > 0 else {
            return false
        }
        let hash = Data(SHA256.hash(data: spki))
        return pins.contains(hash)
    }
}

public enum SPKI {
    /// DER SubjectPublicKeyInfo for an uncompressed P-256 point.
    public static func ecdsaP256(_ externalKey: Data) throws -> Data {
        guard externalKey.count == 65, externalKey[0] == 0x04 else {
            throw TesseraError.unsupported("TLS leaf is not an ECDSA P-256 key")
        }
        let prefix = Data([
            0x30, 0x59,
            0x30, 0x13,
            0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
            0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
            0x03, 0x42, 0x00,
        ])
        return prefix + externalKey
    }
}

public enum RelayURLSessionFactory {
    public static func make(pins: [String]) throws -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.tlsMinimumSupportedProtocolVersion = .TLSv13
        configuration.tlsMaximumSupportedProtocolVersion = .TLSv13
        configuration.urlCache = nil
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.waitsForConnectivity = false
        configuration.timeoutIntervalForRequest = 15
        configuration.timeoutIntervalForResource = 30
        let delegate = try RelayURLSessionDelegate(pins: pins)
        return URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
    }
}
