import NearSignerCore
import SwiftUI

/// Lists the wallets (recovery phrases, imported keys, Secure Enclave keys). Tapping one makes it
/// the wallet computers connect to.
struct WalletsView: View {
    let model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var renaming: Wallet?
    @State private var draftName = ""
    @State private var removing: Wallet?

    var body: some View {
        NavigationStack {
            List {
                Section {
                    ForEach(model.wallets.wallets) { wallet in
                        HStack(spacing: 12) {
                            Button {
                                model.setActiveWallet(wallet.id)
                                dismiss()
                            } label: {
                                WalletRow(wallet: wallet, isActive: wallet.id == model.activeWallet?.id)
                                    .contentShape(Rectangle())
                            }
                            .buttonStyle(.borderless)
                            .foregroundStyle(Color.primary)

                            Menu {
                                Button("Rename", systemImage: "pencil") {
                                    draftName = wallet.name
                                    renaming = wallet
                                }
                                Button("Remove from this phone", systemImage: "trash", role: .destructive) {
                                    removing = wallet
                                }
                            } label: {
                                Image(systemName: "ellipsis.circle")
                                    .font(.title3)
                                    .foregroundStyle(.secondary)
                            }
                            .buttonStyle(.borderless)
                            .accessibilityLabel("Options for \(wallet.name)")
                        }
                    }
                } footer: {
                    Text("Computers connect to the selected wallet. Each recovery phrase, private key or Secure Enclave key is a separate wallet.")
                }

                Section {
                    NavigationLink {
                        AddWalletView(model: model, onFinished: { dismiss() })
                    } label: {
                        Label("Add wallet", systemImage: "plus.circle.fill")
                    }
                }
            }
            .navigationTitle("Wallets")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    CloseButton { dismiss() }
                }
            }
            .alert("Rename wallet", isPresented: Binding(
                get: { renaming != nil }, set: { if !$0 { renaming = nil } }
            )) {
                TextField("Name", text: $draftName)
                Button("Save") {
                    if let wallet = renaming, !draftName.trimmingCharacters(in: .whitespaces).isEmpty {
                        model.renameWallet(wallet.id, to: draftName)
                    }
                }
                Button("Cancel", role: .cancel) {}
            }
            .alert(removing.map { "Remove \($0.name)?" } ?? "", isPresented: Binding(
                get: { removing != nil }, set: { if !$0 { removing = nil } }
            )) {
                Button("Remove", role: .destructive) {
                    guard let wallet = removing else { return }
                    Task {
                        if await !model.removeWallet(wallet.id) { dismiss() }
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text(removing?.kind == .privateKey
                    ? "The private key is deleted from this phone. Without a copy of it, the funds are lost forever: nobody can recover them."
                    : "Its key is deleted from this phone. Without the recovery phrase, the funds are lost forever: nobody can recover them.")
            }
        }
    }
}

struct WalletRow: View {
    let wallet: Wallet
    let isActive: Bool

    private var subtitle: String {
        let accounts = wallet.accounts.count == 1 ? "1 account" : "\(wallet.accounts.count) accounts"
        switch wallet.kind {
        case .recoveryPhrase: return "Recovery phrase · \(accounts)"
        case .privateKey: return wallet.singleKeyType == .mlDsa65 ? "Quantum-safe private key" : "Private key"
        case .secureEnclave: return "Secure Enclave · no recovery phrase"
        }
    }

    private var symbol: String {
        switch wallet.kind {
        case .recoveryPhrase: return "list.bullet.rectangle.portrait.fill"
        case .privateKey: return "key.fill"
        case .secureEnclave: return "lock.shield.fill"
        }
    }

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: symbol)
                .font(.title3)
                .foregroundStyle(Color.accentColor)
                .frame(width: 40, height: 40)
                .background(Color.accentColor.opacity(0.14), in: Circle())
            // Inside a button's label text centers by default; a wrapped subtitle must stay left.
            VStack(alignment: .leading, spacing: 2) {
                Text(wallet.name)
                    .font(.body.weight(.semibold))
                Text(subtitle)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            .multilineTextAlignment(.leading)
            .frame(maxWidth: .infinity, alignment: .leading)
            if isActive {
                Image(systemName: "checkmark")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(Color.accentColor)
                    .accessibilityLabel("Selected")
            }
        }
        .padding(.vertical, 2)
    }
}

/// The three ways to add a wallet, reusing the onboarding screens.
struct AddWalletView: View {
    let model: AppModel
    let onFinished: () -> Void

    var body: some View {
        List {
            Section {
                NavigationLink {
                    CreateWalletView(model: model, onFinished: onFinished)
                } label: {
                    Label("Create a new wallet", systemImage: "sparkles")
                }
                NavigationLink {
                    RestoreWalletView(model: model, onFinished: onFinished)
                } label: {
                    Label("Restore with a recovery phrase", systemImage: "list.bullet.rectangle.portrait")
                }
                NavigationLink {
                    ImportKeyView(model: model, onFinished: onFinished)
                } label: {
                    Label("Import a private key", systemImage: "key")
                }
            } footer: {
                Text("Each wallet has its own accounts (a new wallet's recovery phrase gives a classic and a quantum-safe account). You can switch between wallets at any time.")
            }
            Section {
                NavigationLink {
                    QuantumWalletView(model: model, onFinished: onFinished)
                } label: {
                    Label("Secure Enclave key, no recovery phrase", systemImage: "lock.shield")
                }
                .disabled(!SecureKeyVault.supportsQuantumSafeKeys)
            } header: {
                Text("Advanced")
            } footer: {
                Text(SecureKeyVault.supportsQuantumSafeKeys
                    ? "A quantum-safe key the Secure Enclave makes and keeps: it never leaves the chip, and there is no phrase to back it up."
                    : "A quantum-safe key the Secure Enclave makes and keeps. Needs iOS 26 or newer.")
            }
        }
        .navigationTitle("Add wallet")
        .navigationBarTitleDisplayMode(.inline)
    }
}
