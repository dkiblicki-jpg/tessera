import AuthenticationServices
import SwiftUI
import TesseraCore
import UIKit

struct AddPasskeySheet: View {
    @ObservedObject var app: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var code = ""
    @State private var busy = false
    @State private var error: String?
    @State private var completed = false

    var body: some View {
        NavigationView {
            Form {
                if completed {
                    Section {
                        Text("Backup passkey added")
                            .font(.headline)
                        Text("The existing passkey remains valid. The new passkey can be used for future sign-in and step-up.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                    Section {
                        Button("Close") { dismiss() }
                    }
                } else {
                    Section {
                        Text("Add backup passkey")
                            .font(.headline)
                        Text("Confirm the current passkey and TOTP first. A second passkey is then created on this device; the existing passkeys are not replaced.")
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
                        Button("Add backup passkey") {
                            Task { await add() }
                        }
                        .disabled(busy || code.count != 6)
                    }
                }
            }
            .navigationTitle("Backup passkey")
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
    private func add() async {
        busy = true
        error = nil
        defer { busy = false }
        do {
            let auth = try app.auth()
            let step = try await auth.beginStepUp(action: "passkey.add")
            let ceremony = PasskeyCeremony()
            let assertion = try await ceremony.assertion(
                options: step,
                presentationAnchor: anchor
            )
            let token = try await auth.verifyStepUp(
                flowId: step.flowId,
                webauthnResponseJson: assertion,
                totpCode: code
            )
            let options = try await auth.beginAddPasskey(stepUpToken: token.stepUpToken)
            let response = try await ceremony.registration(
                options: options,
                presentationAnchor: anchor
            )
            _ = try await auth.completeAddPasskey(
                flowId: options.flowId,
                responseJson: response
            )
            code = ""
            completed = true
        } catch {
            self.error = error.localizedDescription
        }
    }
}
