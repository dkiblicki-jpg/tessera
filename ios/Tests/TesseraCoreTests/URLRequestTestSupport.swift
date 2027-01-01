import Foundation

extension URLRequest {
    /// URLSession exposes request bodies to URLProtocol as a stream rather than
    /// `httpBody`. Tests need the bytes to assert what the client sent.
    var testBody: Data? {
        if let body = httpBody {
            return body
        }
        guard let stream = httpBodyStream else {
            return nil
        }
        stream.open()
        defer { stream.close() }
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        while stream.hasBytesAvailable {
            let count = buffer.withUnsafeMutableBytes { raw -> Int in
                guard let base = raw.bindMemory(to: UInt8.self).baseAddress else {
                    return -1
                }
                return stream.read(base, maxLength: raw.count)
            }
            if count > 0 {
                data.append(contentsOf: buffer.prefix(count))
            } else if count < 0 {
                return nil
            } else {
                break
            }
        }
        return data
    }
}
