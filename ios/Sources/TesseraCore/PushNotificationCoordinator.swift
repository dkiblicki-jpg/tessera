import Foundation
import UIKit
import UserNotifications

public enum PushNotificationError: Error, Sendable {
    case authorizationDenied
}

public enum APNsTokenFormatter {
    /// APNs device tokens are opaque bytes; the server stores a lowercase hex
    /// string and never derives identity/content from it.
    public static func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }
}

/// APNs app integration: permission request, remote-notification registration,
/// token upload to the auth server and generic notification presentation.
/// The notification payload is always generic; it may only trigger a pull.
@MainActor
public final class TesseraPushCoordinator: NSObject, UNUserNotificationCenterDelegate {
    private let auth: TesseraAuthClient
    private let center: UNUserNotificationCenter
    private let onOpen: () -> Void

    public init(
        auth: TesseraAuthClient,
        center: UNUserNotificationCenter = .current(),
        onOpen: @escaping () -> Void
    ) {
        self.auth = auth
        self.center = center
        self.onOpen = onOpen
        super.init()
        center.delegate = self
    }

    /// Requests notification permission. If granted, the app delegate still
    /// has to call `UIApplication.shared.registerForRemoteNotifications()`;
    /// this method does that only after permission succeeds.
    public func enable() async throws {
        let granted = try await center.requestAuthorization(
            options: [.alert, .badge, .sound]
        )
        guard granted else {
            throw PushNotificationError.authorizationDenied
        }
        UIApplication.shared.registerForRemoteNotifications()
    }

    public func disable() async {
        UIApplication.shared.unregisterForRemoteNotifications()
        try? await auth.deletePushToken()
    }

    /// Call from `application(_:didRegisterForRemoteNotificationsWithDeviceToken:)`.
    public func handleDeviceToken(_ data: Data) async throws {
        let token = APNsTokenFormatter.hex(data)
        guard !token.isEmpty else { return }
        _ = try await auth.registerPushToken(provider: "apns", token: token)
    }

    /// Call from `application(_:didFailToRegisterForRemoteNotificationsWithError:)`.
    public func handleRegistrationFailure(_ error: Error) {
        // The app remains usable via pull/poll; no token is registered.
        _ = error
    }

    public func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        // Generic localizable alert; no sender/content is in userInfo.
        [.banner, .list]
    }

    public func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse
    ) async {
        // Notification tap only triggers a pull; content is never trusted.
        onOpen()
    }
}
