import SwiftUI
import TesseraCore

struct SettingsView: View {
    @ObservedObject var app: AppModel
    @State private var actionDevice: DeviceView?
    @State private var action = "device.approve"
    @State private var showDeleteAccount = false
    @State private var showRotateRecoveryCodes = false
    @State private var showResetTotp = false
    @State private var showClearHistory = false
    @State private var showRenameDevice = false
    @State private var showAddPasskey = false
    @State private var removePasskeyTarget: PasskeyView?
    @State private var showRenamePasskey = false
    @State private var renamePasskeyID = ""
    @State private var renamePasskeyText = ""
    @State private var renameDeviceID = ""
    @State private var renameDeviceText = ""

    var body: some View {
        List {
            Section("Devices") {
                ForEach(app.devices, id: \.id) { device in
                    VStack(alignment: .leading, spacing: 6) {
                        Text(device.deviceName ?? device.id).font(.headline)
                        Text("\(device.platform) · \(device.status)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        if device.current {
                            Text("This device").font(.caption)
                        }
                        if device.status != "revoked" {
                            Button("Rename") {
                                renameDeviceID = device.id
                                renameDeviceText = device.deviceName ?? ""
                                showRenameDevice = true
                            }
                        }
                        if !device.current && device.status == "pending" {
                            Button("Approve") {
                                action = "device.approve"
                                actionDevice = device
                            }
                        }
                        if !device.current && device.status != "revoked" &&
                            device.status != "pending" {
                            Button("Revoke", role: .destructive) {
                                action = "device.revoke"
                                actionDevice = device
                            }
                        }
                    }
                }
            }
            if !app.recoveryRequests.isEmpty {
                Section("Pending recovery requests") {
                    ForEach(app.recoveryRequests, id: \.requestId) { request in
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Requested \(request.requestedAt)")
                                .font(.footnote)
                            Text("Claim available \(request.notBefore)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Button("Cancel recovery", role: .destructive) {
                                Task {
                                    await app.cancelRecovery(requestId: request.requestId)
                                }
                            }
                        }
                    }
                }
            }
            Section("Sessions") {
                if let current = app.currentDevice {
                    Button("Revoke all other devices") {
                        action = "device.revoke_all"
                        actionDevice = current
                    }
                }
                Button("Rotate recovery codes") {
                    showRotateRecoveryCodes = true
                }
                Button("Reset authenticator (TOTP)") {
                    showResetTotp = true
                }
            }
            Section("Passkeys") {
                ForEach(Array(app.passkeys.enumerated()), id: \.element.id) { index, passkey in
                    VStack(alignment: .leading, spacing: 4) {
                        Text(passkey.label ?? "Passkey \(index + 1)").font(.headline)
                        Text("Created \(passkey.createdAt ?? "unknown")")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text("Last used \(passkey.lastUsedAt ?? "never")")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Button("Rename") {
                            renamePasskeyID = passkey.id
                            renamePasskeyText = passkey.label ?? ""
                            showRenamePasskey = true
                        }
                        if app.passkeys.count > 1 {
                            Button("Remove", role: .destructive) {
                                removePasskeyTarget = passkey
                            }
                        }
                    }
                }
                Button("Add backup passkey") {
                    showAddPasskey = true
                }
                Text("Sign-in requires a passkey and TOTP. The last passkey cannot be removed.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            Section("Local history") {
                Button("Clear retained chat history", role: .destructive) {
                    showClearHistory = true
                }
            }
            Section {
                Button("Sign out", role: .destructive) {
                    Task { await app.signOut() }
                }
            }
            Section("Privacy") {
                Text("Messages are end-to-end encrypted. The relay stores only opaque envelopes for up to 7 days.")
                    .font(.footnote)
                Text("Contact discovery is not enabled. Contacts are added by opaque routing id only.")
                    .font(.footnote)
            }
            Section("Danger zone") {
                Button("Delete account", role: .destructive) {
                    showDeleteAccount = true
                }
            }
        }
        .navigationTitle("Settings")
        .sheet(item: $actionDevice) { device in
            StepUpSheet(app: app, device: device, action: action)
        }
        .sheet(isPresented: $showDeleteAccount) {
            DeleteAccountSheet(app: app)
        }
        .sheet(isPresented: $showRotateRecoveryCodes) {
            RotateRecoveryCodesSheet(app: app)
        }
        .sheet(isPresented: $showResetTotp) {
            ResetTotpSheet(app: app)
        }
        .sheet(isPresented: $showAddPasskey) {
            AddPasskeySheet(app: app)
        }
        .sheet(item: $removePasskeyTarget) { passkey in
            RemovePasskeySheet(app: app, passkey: passkey)
        }
        .alert("Clear retained chat history?", isPresented: $showClearHistory) {
            Button("Clear", role: .destructive) {
                Task { await app.clearHistory() }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("All retained local messages and attachment ciphertext are deleted on this device. Contacts and Signal sessions remain. Nothing is sent to the server. This cannot be undone.")
        }
        .alert("Rename device", isPresented: $showRenameDevice) {
            TextField("Device name", text: $renameDeviceText)
            Button("Save") {
                Task {
                    await app.renameDevice(id: renameDeviceID, name: renameDeviceText)
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Device names are encrypted at rest on the server and visible to your other signed-in devices.")
        }
        .alert("Rename passkey", isPresented: $showRenamePasskey) {
            TextField("Passkey label", text: $renamePasskeyText)
            Button("Save") {
                Task {
                    await app.renamePasskey(id: renamePasskeyID, label: renamePasskeyText)
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Labels are encrypted account metadata and are visible to your other signed-in devices.")
        }
    }
}
