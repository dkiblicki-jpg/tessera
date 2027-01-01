import SwiftUI
import TesseraCore

struct ChatListView: View {
    @ObservedObject var app: AppModel
    @State private var showNewChat = false
    @State private var error: String?

    var body: some View {
        NavigationView {
            List {
                chatsSection
                contactsSection
                if let error {
                    Text(error).foregroundStyle(.red).font(.footnote)
                }
            }
            .navigationTitle("Tessera")
            .toolbar { toolbar }
            .refreshable { await app.reload() }
            .task { await app.reload() }
            .sheet(isPresented: $showNewChat) {
                AddContactView(app: app)
            }
        }
    }

    @ViewBuilder
    private var chatsSection: some View {
        if !app.conversations.isEmpty {
            Section("Chats") {
                ForEach(app.conversations, id: \.conversationID) { summary in
                    conversationRow(summary)
                }
            }
        }
    }

    @ViewBuilder
    private func conversationRow(_ summary: ConversationSummary) -> some View {
        if let contact = app.contacts.first(where: {
            $0.accountId == summary.conversationID
        }) {
            NavigationLink {
                ChatView(app: app, contact: contact)
            } label: {
                ConversationLabel(contact: contact, lastBody: summary.lastBody)
            }
        }
    }

    private var contactsSection: some View {
        Section("Contacts") {
            ForEach(app.contacts, id: \.accountId) { contact in
                NavigationLink {
                    ChatView(app: app, contact: contact)
                } label: {
                    Text(contact.displayName ?? contact.accountId)
                }
            }
        }
    }

    @ToolbarContentBuilder
    private var toolbar: some ToolbarContent {
        ToolbarItem(placement: .navigationBarLeading) {
            NavigationLink {
                SettingsView(app: app)
            } label: {
                Image(systemName: "gearshape")
            }
        }
        ToolbarItem(placement: .navigationBarTrailing) {
            Button {
                showNewChat = true
            } label: {
                Image(systemName: "plus")
            }
        }
    }
}

private struct ConversationLabel: View {
    let contact: LocalContact
    let lastBody: Data

    var body: some View {
        VStack(alignment: .leading) {
            Text(contact.displayName ?? String(contact.accountId.prefix(12)))
                .font(.headline)
            Text(String(decoding: lastBody, as: UTF8.self))
                .font(.footnote)
                .lineLimit(1)
        }
    }
}
