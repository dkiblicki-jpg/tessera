import AuthenticationServices
import SwiftUI
import TesseraCore
import UIKit

struct RemovePasskeySheet: View {
    @ObservedObject var app: AppModel
    let passkey: PasskeyView
    @Environment(\.dismiss) private var dismiss
    @State private var code = ""
    @State private var busy = false
    @State private var error: String?
    @State private var removed = false

    var body: some View {
        NavigationView {
            Form {
                if removed {
                    Section {
                        Text("Passkey removed")
                            .font(.headline)
                        Text("The remaining passkeys are unchanged.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                    Section {
                        Button("Close") { dismiss() }
                    }
                } else {
                    Section {
                        Text("Remove passkey")
                            .font(.headline)
                        Text("Confirm the current passkey and TOTP. The last passkey cannot be removed because passkey and TOTP are both required for sign-in.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                    Section {
                        TextField("Current TOTP code", text: $code)
                            .keyboardType(.numberPad)
                        if busy { ProgressView() }
                        if let error {
                            Text(error).foregroundStyle(.red).font(.footnote)
                        }
                    }
                    Section {
                        Button("Remove passkey", role: .destructive) {
                            Task { await remove() }
                        }
                        .disabled(busy || code.count != 6)
                    }
                }
            }
            .navigationTitle("Remove passkey")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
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
    private func remove() async {
        busy = true
        error = nil
        defer { busy = false }
        do {
            let auth = try app.auth()
            let options = try await auth.beginStepUp(action: "passkey.remove")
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
            try await auth.removePasskey(
                id: passkey.id,
                stepUpToken: token.stepUpToken
            )
            code = ""
            await app.reload()
            removed = true
        } catch {
            self.error = error.localizedDescription
        }
    }
}
