import SwiftUI
import TesseraCore

enum ContactQR {
    static let scheme = "tessera"
    static let host = "contact"

    static func payload(routingId: String) -> Data {
        Data("\(scheme)://\(host)/\(routingId)".utf8)
    }

    static func parse(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if let url = URL(string: trimmed),
           url.scheme?.lowercased() == scheme,
           url.host?.lowercased() == host {
            let path = url.path.trimmingCharacters(
                in: CharacterSet(charactersIn: "/")
            )
            return path.isEmpty ? nil : path
        }
        return trimmed
    }
}

struct AddContactView: View {
    @ObservedObject var app: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var routingId = ""
    @State private var displayName = ""
    @State private var showScanner = false
    @State private var busy = false
    @State private var error: String?

    var body: some View {
        NavigationView {
            Form {
                Section("Add by routing id") {
                    TextField("Routing id", text: $routingId)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Local name (optional)", text: $displayName)
                        .autocorrectionDisabled()
                    Button("Add contact") {
                        Task { await add() }
                    }
                    .disabled(busy || routingId.trimmingCharacters(
                        in: .whitespacesAndNewlines
                    ).isEmpty)
                    Button("Scan QR") {
                        showScanner = true
                    }
                    .disabled(busy)
                }
                if let current = app.currentDevice?.routingId {
                    Section("My QR") {
                        QRCodeView(data: ContactQR.payload(routingId: current))
                        Text(current).font(.footnote.monospaced())
                        Text("Contains only the opaque routing id. Never share phone numbers or message keys.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                if busy { Section { ProgressView() } }
                if let error {
                    Section {
                        Text(error).foregroundStyle(.red).font(.footnote)
                    }
                }
            }
            .navigationTitle("Add contact")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
            .fullScreenCover(isPresented: $showScanner) {
                NavigationView {
                    QRScannerView { code in
                        if let parsed = ContactQR.parse(code) {
                            routingId = parsed
                        }
                        showScanner = false
                    }
                    .ignoresSafeArea()
                    .navigationTitle("Scan contact")
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Cancel") { showScanner = false }
                        }
                    }
                }
            }
        }
    }

    @MainActor
    private func add() async {
        guard let id = ContactQR.parse(routingId) else {
            error = "Enter a routing id."
            return
        }
        busy = true
        error = nil
        defer { busy = false }
        do {
            try await app.newContact(
                routingId: id,
                displayName: displayName
            )
            dismiss()
        } catch {
            self.error = error.localizedDescription
        }
    }
}
