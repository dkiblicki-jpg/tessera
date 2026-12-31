import BackgroundTasks
import Foundation
import UserNotifications

public struct RetentionReport: Sendable, Equatable {
    public let removedMessageIDs: [String]
    public let removedBlobCount: Int
}

/// Coordinates local retention and notification cleanup. BGTask execution is
/// opportunistic: iOS may delay or skip it, and the app also purges on every
/// foreground/background transition.
public final class RetentionCoordinator {
    private let history: LocalHistory
    private let attachments: LocalAttachmentStore
    private let notificationCenter: UNUserNotificationCenter

    public init(history: LocalHistory,
                attachments: LocalAttachmentStore,
                notificationCenter: UNUserNotificationCenter = .current()) {
        self.history = history
        self.attachments = attachments
        self.notificationCenter = notificationCenter
    }

    @discardableResult
    public func purgeExpired(now: Date = Date()) throws -> RetentionReport {
        let ids = try history.purgeExpired(now: now)
        let blobs = try attachments.purgeExpired(now: now)
        if !ids.isEmpty {
            // Notification identifiers are expected to equal local message ids.
            notificationCenter.removeDeliveredNotifications(withIdentifiers: ids)
            notificationCenter.removePendingNotificationRequests(withIdentifiers: ids)
        }
        return RetentionReport(removedMessageIDs: ids, removedBlobCount: blobs)
    }
}

/// Best-effort BGAppRefresh hook. Register during app launch, after the
/// database/store has been initialized. The Info.plist
/// BGTaskSchedulerPermittedIdentifiers array must contain `identifier`.
public final class RetentionBackgroundTasks {
    public let identifier: String
    private let coordinator: RetentionCoordinator

    public init(identifier: String, coordinator: RetentionCoordinator) {
        self.identifier = identifier
        self.coordinator = coordinator
    }

    @discardableResult
    public func register() -> Bool {
        return BGTaskScheduler.shared.register(
            forTaskWithIdentifier: identifier,
            using: nil
        ) { [weak self] task in
            guard let self else {
                task.setTaskCompleted(success: false)
                return
            }
            self.handle(task)
        }
    }

    public func schedule() throws {
        let request = BGAppRefreshTaskRequest(identifier: identifier)
        request.earliestBeginDate = Date(timeIntervalSinceNow: 60 * 60)
        try BGTaskScheduler.shared.submit(request)
    }

    private func handle(_ task: BGTask) {
        let job = Task { [coordinator] in
            do {
                _ = try coordinator.purgeExpired()
                task.setTaskCompleted(success: true)
            } catch {
                task.setTaskCompleted(success: false)
            }
        }
        task.expirationHandler = {
            job.cancel()
        }
    }
}
