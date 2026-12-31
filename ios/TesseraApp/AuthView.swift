import AuthenticationServices
import SwiftUI
import TesseraCore
import UIKit

struct AuthView: View {
    enum Stage {
        case phone
        case sms
        case registerPasskey
        case totp
        case recovery
        case loginPasskey
        case loginTotp
    }

    @ObservedObject var app: AppModel
    @State private var stage: Stage = .phone
    @State private var phone = ""
    @State private var code = ""
    @State private var challengeId = ""
    @State private var ticket = ""
    @State private var totpSecret = ""
    @State private var totpCode = ""
    @State private var recoveryCodes: [String] = []
    @State private var error: String?
    @State private var busy = false
    @State private var showRecovery = false

    var body: some View {
        NavigationView {
            Form {
                if let appError = app.error {
                    Section {
                        Text(appError).foregroundStyle(.red).font(.footnote)
                    }
                }
                Section {
                    switch stage {
                    case .phone:
                        TextField("Phone", text: $phone)
                            .keyboardType(.phonePad)
                        Button("Create account") {
                            Task { await startSms() }
                        }
                        Button("Sign in with passkey") {
                            Task { await signIn() }
                        }
                        Button("Can't sign in? Recover account") {
                            showRecovery = true
                        }
                    case .sms:
                        TextField("SMS code", text: $code)
                            .keyboardType(.numberPad)
                        Button("Verify") {
                            Task { await verifySms() }
                        }
                    case .registerPasskey:
                        Button("Create passkey") {
                            Task { await registerPasskey() }
                        }
                    case .totp:
                        Text("Authenticator secret")
                        Text(totpSecret).font(.footnote.monospaced())
                        TextField("6-digit code", text: $totpCode)
                            .keyboardType(.numberPad)
                        Button("Confirm TOTP") {
                            Task { await confirmTotp() }
                        }
                    case .recovery:
                        Text("Store these recovery codes offline. They are shown once.")
                        ForEach(recoveryCodes, id: \.self) { recoveryCode in
                            Text(recoveryCode).font(.footnote.monospaced())
                        }
                        Button("I stored the codes") {
                            Task { await completeRegistration() }
                        }
                    case .loginPasskey:
                        Text("Use your passkey to sign in on this new device.")
                        Button("Sign in with passkey") {
                            Task { await signIn() }
                        }
                    case .loginTotp:
                        TextField("Authenticator code", text: $code)
                            .keyboardType(.numberPad)
                        Button("Verify TOTP") {
                            Task { await completeLogin() }
                        }
                    }
                    if busy { ProgressView() }
                    if let error {
                        Text(error).foregroundStyle(.red).font(.footnote)
                    }
                }
            }
            .navigationTitle("Tessera")
            .sheet(isPresented: $showRecovery) {
                RecoveryView(app: app)
            }
        }
    }

    private var anchor: ASPresentationAnchor {
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        return scenes.flatMap { $0.windows }.first(where: { $0.isKeyWindow })
            ?? ASPresentationAnchor()
    }

    @MainActor
    private func startSms() async {
        busy = true
        error = nil
        defer { busy = false }
        do {
            let auth = try app.auth()
            let start = try await auth.startSms(phone: phone)
            challengeId = start.challengeId
            stage = .sms
        } catch {
            self.error = error.localizedDescription
        }
    }

    @MainActor
    private func verifySms() async {
        busy = true
        error = nil
        defer { busy = false }
        do {
            let auth = try app.auth()
            let result = try await auth.verifySms(challengeId: challengeId, code: code)
            guard result.mode == "register", let resultTicket = result.ticket else {
                self.error = "Use passkey sign-in for an existing account."
                stage = .loginPasskey
                return
            }
            ticket = resultTicket
            stage = .registerPasskey
        } catch {
            self.error = error.localizedDescription
        }
    }

    @MainActor
    private func registerPasskey() async {
        busy = true
        error = nil
        defer { busy = false }
        do {
            let auth = try app.auth()
            let options = try await auth.beginPasskeyRegistration(ticket: ticket)
            let ceremony = PasskeyCeremony()
            let response = try await ceremony.registration(
                options: options,
                presentationAnchor: anchor
            )
            _ = try await auth.completePasskeyRegistration(
                flowId: options.flowId,
                responseJson: response
            )
            let secret = TotpGenerator.generateSecret()
            _ = try await auth.enrollTotp(ticket: ticket, secretBase32: secret)
            totpSecret = secret
            stage = .totp
        } catch {
            self.error = error.localizedDescription
        }
    }

    @MainActor
    private func confirmTotp() async {
        busy = true
        error = nil
        defer { busy = false }
        do {
            let auth = try app.auth()
            let result = try await auth.confirmTotp(ticket: ticket, code: totpCode)
            guard result.confirmed else {
                self.error = "TOTP was not confirmed."
                return
            }
            let codes = try RecoveryCodes.generate()
            _ = try await auth.storeRecoveryCodes(ticket: ticket, hashes: codes.hashes)
            recoveryCodes = codes.codes
            stage = .recovery
        } catch {
            self.error = error.localizedDescription
        }
    }

    @MainActor
    private func completeRegistration() async {
        busy = true
        error = nil
        defer { busy = false }
        do {
            let auth = try app.auth()
            _ = try await auth.completeRegistration(ticket: ticket)
            try await app.finishAuthentication()
        } catch {
            self.error = error.localizedDescription
        }
    }

    @MainActor
    private func signIn() async {
        busy = true
        error = nil
        defer { busy = false }
        do {
            let auth = try app.auth()
            let options = try await auth.beginPasskeyLogin()
            let ceremony = PasskeyCeremony()
            let response = try await ceremony.assertion(
                options: options,
                presentationAnchor: anchor
            )
            let result = try await auth.completePasskeyLogin(
                flowId: options.flowId,
                responseJson: response
            )
            ticket = result.ticket
            stage = .loginTotp
        } catch {
            self.error = error.localizedDescription
        }
    }

    @MainActor
    private func completeLogin() async {
        busy = true
        error = nil
        defer { busy = false }
        do {
            let auth = try app.auth()
            _ = try await auth.verifyLoginTotp(ticket: ticket, code: code)
            try await app.finishAuthentication()
        } catch {
            self.error = error.localizedDescription
        }
    }
}
