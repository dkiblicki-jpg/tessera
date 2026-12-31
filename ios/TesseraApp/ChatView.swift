import SwiftUI
import TesseraCore
import UIKit
import UniformTypeIdentifiers

struct ChatView: View {
    @ObservedObject var app: AppModel
    let contact: LocalContact
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""
    @State private var error: String?
    @State private var busy = false
    @State private var showImporter = false
    @State private var showRename = false
    @State private var renameText = ""
    @State private var showDeleteConversation = false
    @State private var showRemoveContact = false
    @State private var showReport = false

    private var current: LocalContact {
        app.contacts.first(where: { $0.accountId == contact.accountId }) ?? contact
    }

    private var blocked: Bool {
        app.blockedAccounts.contains(current.accountId)
    }

    var body: some View {
        let messages = app.messages(for: current)
        List(messages, id: \.id) { message in
            HStack {
                if message.direction == .outgoing { Spacer(minLength: 40) }
                Text(String(decoding: message.body, as: UTF8.self))
                    .padding(8)
                    .background(
                        message.direction == .outgoing
                            ? Color.accentColor.opacity(0.25)
                            : Color.secondary.opacity(0.15)
                    )
                    .clipShape(RoundedRectangle(cornerRadius: 12))
                if message.direction == .incoming { Spacer(minLength: 40) }
            }
        }
        .safeAreaInset(edge: .bottom) {
            VStack(alignment: .leading, spacing: 6) {
                if blocked {
                    Text("Contact is blocked locally. New messages are discarded. Unblock to message them.")
                        .foregroundStyle(.red)
                        .font(.footnote)
                        .padding(.horizontal)
                }
                if let error {
                    Text(error).foregroundStyle(.red).font(.footnote).padding(.horizontal)
                }
                HStack {
                    Button {
                        showImporter = true
                    } label: {
                        Image(systemName: "paperclip")
                    }
                    .disabled(busy || blocked)
                    TextField("Message", text: $text)
                        .textFieldStyle(.roundedBorder)
                        .disabled(blocked)
                    Button("Send") {
                        Task { await send() }
                    }
                    .disabled(
                        busy || blocked ||
                        text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    )
                }
                .padding(.horizontal)
            }
            .padding(.vertical, 6)
            .background(.bar)
        }
        .navigationTitle(
            current.displayName ?? String(current.accountId.prefix(12))
        )
        .toolbar {
            ToolbarItem(placement: .navigationBarTrailing) {
                Menu {
                    Button("Rename contact") {
                        renameText = current.displayName ?? ""
                        showRename = true
                    }
                    Button(blocked ? "Unblock contact" : "Block contact") {
                        Task { await app.setBlocked(contact: current, blocked: !blocked) }
                    }
                    if !app.supportEmail.isEmpty {
                        Button("Report abuse") {
                            showReport = true
                        }
                    }
                    Button("Delete local chat", role: .destructive) {
                        showDeleteConversation = true
                    }
                    Button("Remove contact", role: .destructive) {
                        showRemoveContact = true
                    }
                    NavigationLink {
                        SafetyNumberView(app: app, contact: current)
                    } label: {
                        Label("Safety number", systemImage: "checkmark.shield")
                    }
                } label: {
                    Image(systemName: "ellipsis.circle")
                }
                .accessibilityLabel("Contact actions")
            }
        }
        .alert("Rename contact", isPresented: $showRename) {
            TextField("Local name", text: $renameText)
            Button("Save") {
                Task { await app.renameContact(contact: current, name: renameText) }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("The local name stays on this device; it is not sent to the server.")
        }
        .alert("Delete local chat?", isPresented: $showDeleteConversation) {
            Button("Delete", role: .destructive) {
                Task {
                    await app.deleteConversation(contact: current)
                    dismiss()
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This deletes retained messages and attachment ciphertext for this conversation on this device only. It is not sent to the server and cannot be undone. The contact stays in the local contact list.")
        }
        .alert("Remove contact?", isPresented: $showRemoveContact) {
            Button("Remove", role: .destructive) {
                Task {
                    await app.removeContact(contact: current)
                    dismiss()
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This removes the local contact and deletes the retained local chat (messages and attachment ciphertext) on this device. It is not sent to the server. The contact can be re-added by routing id or QR.")
        }
        .alert("Report abuse?", isPresented: $showReport) {
            Button("Email support") {
                let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.1.0"
                if let url = ReportAbuse.mailtoURL(
                    supportEmail: app.supportEmail,
                    routingID: current.routingId,
                    appVersion: version
                ) {
                    UIApplication.shared.open(url)
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This opens your email app with the contact routing id and app version. Message content is not attached automatically; include only what you choose to share.")
        }
        .task { await app.receive() }
        .fileImporter(isPresented: $showImporter, allowedContentTypes: [.data]) { result in
            handleFile(result)
        }
    }

    @MainActor
    private func send() async {
        let body = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !body.isEmpty else { return }
        busy = true
        error = nil
        defer { busy = false }
        do {
            try await app.sendText(to: current, body: body)
            text = ""
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func handleFile(_ result: Result<URL, Error>) {
        switch result {
        case .failure(let error):
            self.error = error.localizedDescription
        case .success(let url):
            Task { @MainActor in
                busy = true
                error = nil
                defer { busy = false }
                let access = url.startAccessingSecurityScopedResource()
                defer {
                    if access { url.stopAccessingSecurityScopedResource() }
                }
                do {
                    let data = try Data(contentsOf: url)
                    let name = url.lastPathComponent
                    let mime = UTType(filenameExtension: url.pathExtension)?.preferredMIMEType
                    try await app.sendAttachment(
                        to: current,
                        data: data,
                        fileName: name,
                        mimeType: mime
                    )
                } catch {
                    self.error = error.localizedDescription
                }
            }
        }
    }
}
