import Foundation

enum AppConfigError: LocalizedError {
    case missing(String)
    case invalid(String)

    var errorDescription: String? {
        switch self {
        case .missing(let key): return "Missing configuration: \(key)"
        case .invalid(let message): return message
        }
    }
}

struct AppConfig: Sendable {
    let authBaseURL: URL
    let pins: [String]
    let deviceName: String
    let supportEmail: String
    let keychainService = "com.tessera.app"
    let backgroundTaskIdentifier = "com.tessera.app.refresh"
    let applicationSupportDirectory: URL

    static func fromBundle() throws -> AppConfig {
        try parse(info: Bundle.main.infoDictionary ?? [:])
    }

    static func parse(info: [String: Any]) throws -> AppConfig {
        guard let baseString = info["TesseraAuthBaseURL"] as? String,
              !baseString.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw AppConfigError.missing("TesseraAuthBaseURL")
        }
        guard let baseURL = URL(string: baseString),
              baseURL.scheme?.lowercased() == "https",
              baseURL.query == nil, baseURL.fragment == nil else {
            throw AppConfigError.invalid("TesseraAuthBaseURL must be an HTTPS URL without query/fragment")
        }
        let pinString = (info["TesseraTLSPins"] as? String) ?? ""
        let pins = pinString.split(separator: ",").map {
            $0.trimmingCharacters(in: .whitespacesAndNewlines)
        }.filter { !$0.isEmpty }
        guard pins.count == 2, pins.allSatisfy({ $0.hasPrefix("sha256/") }) else {
            throw AppConfigError.invalid("TesseraTLSPins must contain exactly two sha256/ SPKI pins")
        }
        let deviceName = ((info["TesseraDeviceName"] as? String) ?? "Tessera iOS")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !deviceName.isEmpty, deviceName.count <= 64 else {
            throw AppConfigError.invalid("TesseraDeviceName must be 1..64 characters")
        }
        let supportEmail = ((info["TesseraSupportEmail"] as? String) ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if !supportEmail.isEmpty && !supportEmail.contains("@") {
            throw AppConfigError.invalid("TesseraSupportEmail must be a valid e-mail address")
        }
        let support = FileManager.default.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask
        ).first ?? FileManager.default.temporaryDirectory
        try FileManager.default.createDirectory(
            at: support,
            withIntermediateDirectories: true
        )
        return AppConfig(
            authBaseURL: baseURL,
            pins: pins,
            deviceName: deviceName,
            supportEmail: supportEmail,
            applicationSupportDirectory: support
        )
    }
}
