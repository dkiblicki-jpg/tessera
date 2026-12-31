import AuthenticationServices
import SwiftUI
import TesseraCore
import UIKit

struct StepUpSheet: View {
    @ObservedObject var app: AppModel
    let device: DeviceView
    let action: String
    @Environment(\.dismiss) private var dismiss
    @State private var code = ""
    @State private var busy = false
    @State private var error: String?

    var body: some View {
        NavigationView {
            Form {
                Section {
                    Text(actionTitle).font(.headline)
                    if action == "device.revoke_all" {
                        Text("All other devices are revoked; this device stays signed in.")
                            .font(.footnote)
                    } else {
                        Text("Target device: \(device.deviceName ?? device.id)")
                            .font(.footnote)
                    }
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
                    Button(actionTitle) {
                        Task { await perform() }
                    }
                    .disabled(busy || code.count != 6)
                }
            }
            .navigationTitle("Step-up")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
        }
    }

    private var actionTitle: String {
        switch action {
        case "device.approve": return "Approve device"
        case "device.revoke": return "Revoke device"
        case "device.revoke_all": return "Revoke all other devices"
        default: return "Step-up"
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
            let options = try await auth.beginStepUp(action: action)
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
            switch action {
            case "device.approve":
                try await auth.approveDevice(id: device.id, stepUpToken: token.stepUpToken)
            case "device.revoke":
                try await auth.revokeDevice(id: device.id, stepUpToken: token.stepUpToken)
            case "device.revoke_all":
                _ = try await auth.revokeAllDevices(
                    stepUpToken: token.stepUpToken,
                    keepCurrent: true
                )
            default:
                throw TesseraError.invalidInput("unsupported step-up action")
            }
            await app.reload()
            dismiss()
        } catch {
            self.error = error.localizedDescription
        }
    }
}
