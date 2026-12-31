import AuthenticationServices
import SwiftUI
import TesseraCore
import UIKit

struct RotateRecoveryCodesSheet: View {
    @ObservedObject var app: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var code = ""
    @State private var busy = false
    @State private var error: String?
    @State private var newCodes: [String] = []

    var body: some View {
        NavigationView {
            Form {
                if newCodes.isEmpty {
                    Section {
                        Text("All old recovery codes become invalid.")
                            .font(.headline)
                        Text("Ten new codes are generated on this device; only Argon2id hashes are sent to the server. Store the plaintext codes offline after rotation.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                        Text("This action requires a passkey assertion and a TOTP code (step-up).")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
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
                        Button("Rotate recovery codes") {
                            Task { await rotate() }
                        }
                        .disabled(busy || code.count != 6)
                    }
                } else {
                    Section {
                        Text("New recovery codes")
                            .font(.headline)
                        Text("These ten single-use codes are shown once. They replace every old code.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                        ForEach(newCodes, id: \.self) { recoveryCode in
                            Text(recoveryCode)
                                .font(.system(.body, design: .monospaced))
                                .textSelection(.enabled)
                        }
                    }
                    Section {
                        Button("I stored them") {
                            dismiss()
                        }
                    }
                }
            }
            .navigationTitle("Recovery codes")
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
    private func rotate() async {
        busy = true
        error = nil
        defer { busy = false }
        do {
            let auth = try app.auth()
            let options = try await auth.beginStepUp(action: "recovery.rotate")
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
            let generated = try RecoveryCodes.generate()
            _ = try await auth.rotateRecoveryCodes(
                hashes: generated.hashes,
                stepUpToken: token.stepUpToken
            )
            newCodes = generated.codes
            code = ""
        } catch {
            self.error = error.localizedDescription
        }
    }
}
