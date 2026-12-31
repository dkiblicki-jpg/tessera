import AuthenticationServices
import SwiftUI
import TesseraCore
import UIKit

struct ResetTotpSheet: View {
    @ObservedObject var app: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var oldCode = ""
    @State private var newCode = ""
    @State private var busy = false
    @State private var error: String?
    @State private var secret: String?
    @State private var uri: String?
    @State private var stepUpToken: String?
    @State private var completed = false

    var body: some View {
        NavigationView {
            Form {
                if completed {
                    Section {
                        Text("Authenticator reset")
                            .font(.headline)
                        Text("The old TOTP secret has been replaced. Add the new secret to your authenticator if you have not done so.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                    Section {
                        Button("Close") { dismiss() }
                    }
                } else if secret == nil {
                    Section {
                        Text("Reset authenticator")
                            .font(.headline)
                        Text("Confirm the current TOTP factor with passkey + current code. A new secret is generated next and is not installed until a code from the new authenticator is accepted.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                    Section {
                        TextField("Current TOTP code", text: $oldCode)
                            .keyboardType(.numberPad)
                        if busy { ProgressView() }
                        if let error {
                            Text(error).foregroundStyle(.red).font(.footnote)
                        }
                    }
                    Section {
                        Button("Continue with passkey + current code") {
                            Task { await start() }
                        }
                        .disabled(busy || oldCode.count != 6)
                    }
                } else {
                    Section {
                        Text("New authenticator")
                            .font(.headline)
                        Text("Add this secret or otpauth URI to the new authenticator, then enter a code from it. The old secret is replaced only after the new code is accepted.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                        if let uri {
                            QRCodeView(data: Data(uri.utf8))
                        }
                        if let secret {
                            Text(secret)
                                .font(.system(.body, design: .monospaced))
                                .textSelection(.enabled)
                        }
                        if let uri {
                            Text(uri)
                                .font(.caption)
                                .textSelection(.enabled)
                        }
                    }
                    Section {
                        TextField("New 6-digit TOTP code", text: $newCode)
                            .keyboardType(.numberPad)
                        if busy { ProgressView() }
                        if let error {
                            Text(error).foregroundStyle(.red).font(.footnote)
                        }
                    }
                    Section {
                        Button("Confirm reset") {
                            Task { await confirm() }
                        }
                        .disabled(busy || newCode.count != 6)
                    }
                }
            }
            .navigationTitle("Reset authenticator")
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
    private func start() async {
        busy = true
        error = nil
        defer { busy = false }
        do {
            let auth = try app.auth()
            let options = try await auth.beginStepUp(action: "totp.reset")
            let ceremony = PasskeyCeremony()
            let response = try await ceremony.assertion(
                options: options,
                presentationAnchor: anchor
            )
            let token = try await auth.verifyStepUp(
                flowId: options.flowId,
                webauthnResponseJson: response,
                totpCode: oldCode
            )
            let generated = TotpGenerator.generateSecret()
            secret = generated
            uri = "otpauth://totp/Tessera?secret=\(generated)&issuer=Tessera&algorithm=SHA1&digits=6&period=30"
            stepUpToken = token.stepUpToken
            oldCode = ""
        } catch {
            self.error = error.localizedDescription
        }
    }

    @MainActor
    private func confirm() async {
        guard let secret, let stepUpToken else { return }
        busy = true
        error = nil
        defer { busy = false }
        do {
            let auth = try app.auth()
            try await auth.resetTotp(
                secretBase32: secret,
                code: newCode,
                stepUpToken: stepUpToken
            )
            newCode = ""
            completed = true
        } catch {
            self.error = error.localizedDescription
        }
    }
}
