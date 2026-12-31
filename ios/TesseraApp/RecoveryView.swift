import SwiftUI
import TesseraCore

struct RecoveryView: View {
    @ObservedObject var app: AppModel
    @StateObject private var model = RecoveryModel()
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationView {
            Form {
                switch model.stage {
                case .menu:
                    Section("Recovery") {
                        Button("I lost my passkey") {
                            model.stage = .lostPasskey
                        }
                        Button("I lost my authenticator (TOTP)") {
                            Task { await model.startLostTotp() }
                        }
                        Button("I lost both / full recovery (72h)") {
                            model.stage = .delayed
                        }
                    }
                case .lostPasskey:
                    Section("Lost passkey") {
                        TextField("Phone", text: $model.phone)
                            .keyboardType(.phonePad)
                        TextField("TOTP code", text: $model.totpCode)
                            .keyboardType(.numberPad)
                        TextField("Recovery code", text: $model.recoveryCode)
                        Button("Recover passkey") {
                            Task { await model.recoverPasskeyWithTotp() }
                        }
                        Button("Use SMS instead") {
                            Task { await model.sendLostPasskeySms() }
                        }
                    }
                case .lostPasskeySms:
                    Section("Lost passkey — SMS") {
                        TextField("SMS code", text: $model.smsCode)
                            .keyboardType(.numberPad)
                        Button("Verify SMS") {
                            Task { await model.verifyLostPasskeySms() }
                        }
                    }
                case .lostTotp:
                    Section("Lost TOTP") {
                        TextField("Phone (for SMS fallback)", text: $model.phone)
                            .keyboardType(.phonePad)
                        TextField("Recovery code", text: $model.recoveryCode)
                        Button("Recover TOTP") {
                            Task { await model.recoverTotpWithPasskey() }
                        }
                        Button("Use SMS instead") {
                            Task { await model.sendLostTotpSms() }
                        }
                    }
                case .lostTotpSms:
                    Section("Lost TOTP — SMS") {
                        TextField("SMS code", text: $model.smsCode)
                            .keyboardType(.numberPad)
                        Button("Verify SMS") {
                            Task { await model.verifyLostTotpSms() }
                        }
                    }
                case .totpEnroll:
                    Section("New authenticator") {
                        Text("Store this secret in your authenticator:")
                            .font(.footnote)
                        Text(model.totpSecret).font(.footnote.monospaced())
                        TextField("6-digit code", text: $model.newTotpCode)
                            .keyboardType(.numberPad)
                        Button("Confirm TOTP") {
                            Task { await model.confirmNewTotp() }
                        }
                    }
                case .delayed:
                    Section("Full recovery (72h delay)") {
                        Text("Two unused recovery codes and the phone number are required.")
                            .font(.footnote)
                        TextField("Phone", text: $model.phone)
                            .keyboardType(.phonePad)
                        TextField("Recovery code 1", text: $model.recoveryCode)
                        TextField("Recovery code 2", text: $model.recoveryCode2)
                        Button("Start 72h recovery") {
                            Task { await model.startDelayedRecovery() }
                        }
                    }
                case .delayedReady:
                    Section("Recovery requested") {
                        Text("A trusted device can cancel this request. Claim is available from \(model.notBefore).")
                            .font(.footnote)
                        Button("Claim recovery") {
                            Task { await model.claimDelayedRecovery() }
                        }
                    }
                case .recoveryCodes:
                    Section("New recovery codes") {
                        Text("Store these offline. They are shown once.")
                            .font(.footnote)
                        ForEach(model.recoveryCodes, id: \.self) { code in
                            Text(code).font(.footnote.monospaced())
                        }
                        Button("I stored the codes") {
                            Task { await model.completeDelayedRecovery() }
                        }
                    }
                case .loginTotp:
                    Section("Sign in with new factors") {
                        Text("Enter a current TOTP code to finish sign-in.")
                            .font(.footnote)
                        TextField("TOTP code", text: $model.loginCode)
                            .keyboardType(.numberPad)
                        Button("Sign in") {
                            Task { await model.finishLogin() }
                        }
                    }
                }
                if model.busy {
                    Section { ProgressView() }
                }
                if let error = model.error {
                    Section {
                        Text(error).foregroundStyle(.red).font(.footnote)
                    }
                }
                if model.stage != .menu {
                    Section {
                        Button("Back to recovery menu") {
                            model.stage = .menu
                            model.dismissError()
                        }
                    }
                }
            }
            .navigationTitle("Recovery")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
            .task { model.attach(app) }
        }
    }
}
