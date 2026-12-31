import SwiftUI
import TesseraCore

struct ChatListView: View {
    @ObservedObject var app: AppModel
    @State private var showNewChat = false
    @State private var error: String?

    var body: some View {
        NavigationView {
            List {
                if !app.conversations.isEmpty {
                    Section("Chats") {
                        ForEach(app.conversations, id: \.conversationID) { summary in
                            if let contact = app.contacts.first(where: {
                                $0.accountId == summary.conversationID
                            }) {
                                NavigationLink {
                                    ChatView(app: app, contact: contact)
                                } label: {
                                    VStack(alignment: .leading) {
                                        Text(contact.displayName ?? contact.accountId.prefix(12))
                                            .font(.headline)
                                        Text(String(decoding: summary.lastBody, as: UTF8.self))
                                            .font(.footnote)
                                            .lineLimit(1)
                                    }
                                }
                            }
                        }
                    }
                }
                Section("Contacts") {
                    ForEach(app.contacts, id: \.accountId) { contact in
                        NavigationLink {
                            ChatView(app: app, contact: contact)
                        } label: {
                            Text(contact.displayName ?? contact.accountId)
                        }
                    }
                }
                if let error {
                    Text(error).foregroundStyle(.red).font(.footnote)
                }
            }
            .navigationTitle("Tessera")
            .toolbar {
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
            .refreshable { await app.reload() }
            .task { await app.reload() }
            .sheet(isPresented: $showNewChat) {
                AddContactView(app: app)
            }
        }
    }
}
