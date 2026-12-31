import CoreImage.CIFilterBuiltins
import SwiftUI
import TesseraCore
import UIKit

struct SafetyNumberView: View {
    @ObservedObject var app: AppModel
    let contact: LocalContact
    @State private var safetyNumber: SafetyNumber?
    @State private var keyChangePending = false
    @State private var error: String?

    private var current: LocalContact {
        app.contacts.first(where: { $0.accountId == contact.accountId }) ?? contact
    }

    private var isVerified: Bool {
        guard let safetyNumber else { return false }
        return current.verifiedSafetyNumber == safetyNumber.displayable
    }

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                Text("Compare this safety number or QR code with the contact out of band.")
                    .font(.footnote)
                    .multilineTextAlignment(.center)
                    .foregroundStyle(.secondary)
                if let safetyNumber {
                    Text(safetyNumber.displayable)
                        .font(.system(.body, design: .monospaced))
                        .multilineTextAlignment(.center)
                        .textSelection(.enabled)
                    QRCodeView(data: safetyNumber.scannable)
                    if isVerified {
                        Label("Verified", systemImage: "checkmark.shield.fill")
                            .foregroundStyle(.green)
                        if let verifiedAt = current.verifiedAt {
                            Text("Verified at \(verifiedAt.formatted())")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    } else {
                        Button("Mark as verified") {
                            Task { await markVerified(safetyNumber) }
                        }
                        .buttonStyle(.borderedProminent)
                    }
                } else {
                    Text("Safety number is unavailable until a Signal session/identity exists.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                if keyChangePending {
                    VStack(spacing: 8) {
                        Text("The remote identity key changed. Verify the safety number before accepting it.")
                            .font(.footnote)
                            .foregroundStyle(.red)
                        Button("Accept new identity") {
                            Task { await acceptNewIdentity() }
                        }
                        .buttonStyle(.bordered)
                    }
                }
                if let error {
                    Text(error).foregroundStyle(.red).font(.footnote)
                }
            }
            .padding()
        }
        .navigationTitle("Safety number")
        .task { load() }
    }

    private func load() {
        safetyNumber = app.safetyNumber(for: current)
        keyChangePending = app.isKeyChangePending(for: current)
    }

    @MainActor
    private func markVerified(_ value: SafetyNumber) async {
        error = nil
        do {
            try app.markSafetyNumberVerified(value.displayable, for: current)
            await app.reload()
            load()
        } catch {
            self.error = error.localizedDescription
        }
    }

    @MainActor
    private func acceptNewIdentity() async {
        error = nil
        do {
            try app.verifyKeyChange(for: current)
            await app.reload()
            load()
        } catch {
            self.error = error.localizedDescription
        }
    }
}

struct QRCodeView: View {
    let data: Data

    var body: some View {
        if let image = image {
            Image(uiImage: image)
                .interpolation(.none)
                .resizable()
                .scaledToFit()
                .frame(width: 220, height: 220)
                .accessibilityLabel("Safety number QR code")
        } else {
            Text("QR unavailable").font(.footnote)
        }
    }

    private var image: UIImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = data
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        let context = CIContext()
        guard let cgImage = context.createCGImage(output, from: output.extent) else {
            return nil
        }
        return UIImage(cgImage: cgImage)
    }
}
