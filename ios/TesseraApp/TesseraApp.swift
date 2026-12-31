import SwiftUI

@main
struct TesseraApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var app = AppModel()

    var body: some Scene {
        WindowGroup {
            RootView(app: app)
                .task { await app.start() }
        }
    }
}

struct RootView: View {
    @ObservedObject var app: AppModel

    var body: some View {
        Group {
            switch app.phase {
            case .loading:
                ProgressView("Loading")
            case .configuration(let message):
                VStack(spacing: 12) {
                    Text("Configuration required").font(.headline)
                    Text(message).font(.footnote).multilineTextAlignment(.center)
                    Text("Set TesseraAuthBaseURL and two TesseraTLSPins in Info.plist.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .padding()
            case .unauthenticated:
                AuthView(app: app)
            case .pendingApproval:
                PendingApprovalView(app: app)
            case .authenticated:
                ChatListView(app: app)
            }
        }
    }
}
