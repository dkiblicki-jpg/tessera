import AuthenticationServices
import SwiftUI
import TesseraCore
import UIKit

struct DeleteAccountSheet: View {
    @ObservedObject var app: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var code = ""
    @State private var busy = false
    @State private var error: String?

    var body: some View {
        NavigationView {
            Form {
                Section {
                    Text("Delete account permanently").font(.headline)
                    Text("The server account, sessions, devices and recovery codes are deleted. Local messages, attachments, contacts and Signal protocol state on this device are wiped.")
                        .font(.footnote)
                    Text("This cannot be undone.")
                        .font(.footnote)
                        .foregroundStyle(.red)
                }
                Section {
                    TextField("TOTP code", text: $code)
                        .keyboardType(.numberPad)
                    if busy { ProgressView() }
                    if let error {
                        Text(error).foregroundStyle(.red).font(.footnote)
                    }
                }
                Section {
                    Button("Delete account", role: .destructive) {
                        Task { await perform() }
                    }
                    .disabled(busy || code.count != 6)
                }
            }
            .navigationTitle("Delete account")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
        }
    }

    private var anchor: ASPresentationAnchor {
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        return scenes.flatMap { $0.windows }.first(where: { $0.isKeyWindow })
            ?? ASPresentationAnchor()
    }

    @MainActor
    private func perform() async {
        busy = true
        error = nil
        defer { busy = false }
        do {
            let auth = try app.auth()
            let options = try await auth.beginStepUp(action: "account.delete")
            let ceremony = PasskeyCeremony()
            let response = try await ceremony.assertion(
                options: options,
                presentationAnchor: anchor
            )
            let token = try await auth.verifyStepUp(
                flowId: options.flowId,
                webauthnResponseJson: response,
                totpCode: code
            )
            try await app.deleteAccount(stepUpToken: token.stepUpToken)
            dismiss()
        } catch {
            self.error = error.localizedDescription
        }
    }
}
