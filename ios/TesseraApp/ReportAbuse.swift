import Foundation

enum ReportAbuse {
    static let subject = "Tessera abuse report"

    static func body(routingID: String, appVersion: String) -> String {
        """
        Reported routing id: \(routingID)
        App: Tessera \(appVersion) (ios)

        Describe the issue. Message content is not attached automatically; include only what you choose to share.
        """
    }

    static func mailtoURL(
        supportEmail: String,
        routingID: String,
        appVersion: String
    ) -> URL? {
        var components = URLComponents()
        components.scheme = "mailto"
        components.path = supportEmail
        components.queryItems = [
            URLQueryItem(name: "subject", value: subject),
            URLQueryItem(name: "body", value: body(routingID: routingID, appVersion: appVersion)),
        ]
        return components.url
    }
}
