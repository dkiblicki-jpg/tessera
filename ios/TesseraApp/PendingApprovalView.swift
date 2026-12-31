import SwiftUI
import TesseraCore

struct PendingApprovalView: View {
    @ObservedObject var app: AppModel
    @State private var busy = false

    var body: some View {
        VStack(spacing: 16) {
            Image(systemName: "lock.shield")
                .font(.system(size: 44))
            Text("Device approval required")
                .font(.title2)
                .fontWeight(.semibold)
            Text("This new device must be approved from a trusted active device before chats are available.")
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
            if let device = app.currentDevice {
                Text("\(device.deviceName ?? device.id) · \(device.status)")
                    .font(.footnote)
            }
            if let error = app.error {
                Text(error).foregroundStyle(.red).font(.footnote)
            }
            if busy { ProgressView() }
            Button("Refresh approval status") {
                Task {
                    busy = true
                    await app.refreshApproval()
                    busy = false
                }
            }
            .buttonStyle(.borderedProminent)
            .disabled(busy)
            Button("Sign out", role: .destructive) {
                Task { await app.signOut() }
            }
        }
        .padding(24)
    }
}
