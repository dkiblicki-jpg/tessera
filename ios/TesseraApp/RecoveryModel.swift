import AuthenticationServices
import SwiftUI
import TesseraCore
import UIKit

@MainActor
final class RecoveryModel: ObservableObject {
    enum Stage: Equatable {
        case menu
        case lostPasskey
        case lostPasskeySms
        case lostTotp
        case lostTotpSms
        case totpEnroll
        case delayed
        case delayedReady
        case recoveryCodes
        case loginTotp
    }

    enum EnrollMode {
        case lostTotp
        case delayed
    }

    @Published var stage: Stage = .menu
    @Published var phone = ""
    @Published var totpCode = ""
    @Published var recoveryCode = ""
    @Published var recoveryCode2 = ""
    @Published var smsCode = ""
    @Published var newTotpCode = ""
    @Published var loginCode = ""
    @Published var totpSecret = ""
    @Published var recoveryCodes: [String] = []
    @Published var notBefore = ""
    @Published var error: String?
    @Published var busy = false

    private weak var app: AppModel?
    private var challengeId = ""
    private var ticket = ""
    private var loginTicket = ""
    private var requestId = ""
    private var claimSecret = ""
    private var enrollMode: EnrollMode = .lostTotp

    func attach(_ app: AppModel) {
        self.app = app
        let keychain = recoveryKeychain
        if let id = try? keychain.get("request_id"),
           let secret = try? keychain.get("claim_secret"),
           let notBeforeData = try? keychain.get("not_before") {
            requestId = String(decoding: id, as: UTF8.self)
            claimSecret = String(decoding: secret, as: UTF8.self)
            notBefore = String(decoding: notBeforeData, as: UTF8.self)
            if stage == .menu {
                stage = .delayedReady
            }
        }
    }

    func dismissError() {
        error = nil
    }

    func recoverPasskeyWithTotp() async {
        await run {
            let auth = try self.auth()
            self.ticket = try await auth.recoverPasskeyWithTotp(
                phone: self.phone,
                totpCode: self.totpCode,
                recoveryCode: self.recoveryCode
            )
            try await self.registerReplacementPasskey(ticket: self.ticket)
            try await self.beginLogin()
        }
    }

    func sendLostPasskeySms() async {
        await run {
            let auth = try self.auth()
            let start = try await auth.startRecoveryPasskeySms(
                phone: self.phone,
                totpCode: self.totpCode
            )
            self.challengeId = start.challengeId
            self.stage = .lostPasskeySms
        }
    }

    func verifyLostPasskeySms() async {
        await run {
            let auth = try self.auth()
            self.ticket = try await auth.verifyRecoveryPasskeySms(
                phone: self.phone,
                challengeId: self.challengeId,
                code: self.smsCode
            )
            try await self.registerReplacementPasskey(ticket: self.ticket)
            try await self.beginLogin()
        }
    }

    func startLostTotp() async {
        await run {
            try await self.beginLogin(after: .lostTotp)
        }
    }

    func recoverTotpWithPasskey() async {
        await run {
            let auth = try self.auth()
            self.ticket = try await auth.recoverTotpWithPasskey(
                loginTicket: self.loginTicket,
                recoveryCode: self.recoveryCode
            )
            try await self.enrollNewTotp(mode: .lostTotp)
        }
    }

    func sendLostTotpSms() async {
        await run {
            let auth = try self.auth()
            let start = try await auth.startRecoverySms(
                loginTicket: self.loginTicket,
                phone: self.phone
            )
            self.challengeId = start.challengeId
            self.stage = .lostTotpSms
        }
    }

    func verifyLostTotpSms() async {
        await run {
            let auth = try self.auth()
            self.ticket = try await auth.verifyRecoverySms(
                loginTicket: self.loginTicket,
                phone: self.phone,
                challengeId: self.challengeId,
                code: self.smsCode
            )
            try await self.enrollNewTotp(mode: .lostTotp)
        }
    }

    func confirmNewTotp() async {
        await run {
            let auth = try self.auth()
            let result = try await auth.confirmTotp(
                ticket: self.ticket,
                code: self.newTotpCode
            )
            guard result.confirmed else {
                throw TesseraError.invalidInput("TOTP was not confirmed")
            }
            switch self.enrollMode {
            case .lostTotp:
                try await self.beginLogin(after: .loginTotp)
            case .delayed:
                let codes = try RecoveryCodes.generate()
                _ = try await auth.storeRecoveryCodes(
                    ticket: self.ticket,
                    hashes: codes.hashes
                )
                self.recoveryCodes = codes.codes
                self.stage = .recoveryCodes
            }
        }
    }

    func startDelayedRecovery() async {
        await run {
            let auth = try self.auth()
            let start = try await auth.startRecovery(
                phone: self.phone,
                codes: [self.recoveryCode, self.recoveryCode2]
            )
            self.requestId = start.requestId
            self.claimSecret = start.claimSecret
            self.notBefore = start.notBefore
            try? self.recoveryKeychain.set(Data(start.requestId.utf8), for: "request_id")
            try? self.recoveryKeychain.set(Data(start.claimSecret.utf8), for: "claim_secret")
            try? self.recoveryKeychain.set(Data(start.notBefore.utf8), for: "not_before")
            self.stage = .delayedReady
        }
    }

    func claimDelayedRecovery() async {
        await run {
            let auth = try self.auth()
            self.ticket = try await auth.claimRecovery(
                requestId: self.requestId,
                claimSecret: self.claimSecret
            )
            try? self.recoveryKeychain.delete("request_id")
            try? self.recoveryKeychain.delete("claim_secret")
            try? self.recoveryKeychain.delete("not_before")
            try await self.registerReplacementPasskey(ticket: self.ticket)
            try await self.enrollNewTotp(mode: .delayed)
        }
    }

    func completeDelayedRecovery() async {
        await run {
            let auth = try self.auth()
            _ = try await auth.completeRegistration(ticket: self.ticket)
            try await self.finishAuthentication()
        }
    }

    func finishLogin() async {
        await run {
            let auth = try self.auth()
            _ = try await auth.verifyLoginTotp(
                ticket: self.loginTicket,
                code: self.loginCode
            )
            try await self.finishAuthentication()
        }
    }

    private func auth() throws -> TesseraAuthClient {
        guard let app else { throw TesseraSessionError.notBootstrapped }
        return try app.auth()
    }

    private func finishAuthentication() async throws {
        guard let app else { throw TesseraSessionError.notBootstrapped }
        try await app.finishAuthentication()
    }

    private func registerReplacementPasskey(ticket: String) async throws {
        let auth = try self.auth()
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
    }

    private func beginLogin(after stage: Stage = .loginTotp) async throws {
        let auth = try self.auth()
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
        loginTicket = result.ticket
        self.stage = stage
    }

    private func enrollNewTotp(mode: EnrollMode) async throws {
        let auth = try self.auth()
        let secret = TotpGenerator.generateSecret()
        _ = try await auth.enrollTotp(ticket: ticket, secretBase32: secret)
        totpSecret = secret
        enrollMode = mode
        newTotpCode = ""
        stage = .totpEnroll
    }

    private var recoveryKeychain: KeychainStore {
        KeychainStore(service: "com.tessera.app.recovery")
    }

    private var anchor: ASPresentationAnchor {
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        return scenes.flatMap { $0.windows }.first(where: { $0.isKeyWindow })
            ?? ASPresentationAnchor()
    }

    private func run(_ operation: @escaping @MainActor () async throws -> Void) async {
        busy = true
        error = nil
        defer { busy = false }
        do {
            try await operation()
        } catch {
            self.error = error.localizedDescription
        }
    }
}
