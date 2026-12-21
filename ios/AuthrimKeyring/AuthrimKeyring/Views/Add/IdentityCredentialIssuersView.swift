import SwiftUI

/// Where to get an identity credential from: the issuers this build can use. There is no offer link for
/// it, so the wallet starts the request itself, and the person signs in and approves at the issuer.
struct IdentityCredentialIssuersView: View {
    @Environment(WalletModel.self) private var wallet
    let onStarted: () -> Void

    @State private var expandedTestIssuers: Set<String> = []

    private var testIssuerGroups: [(id: String, issuer: URL, name: String, entries: [TestIssuerEntry])] {
        var order: [String] = []
        var groups: [String: [TestIssuerEntry]] = [:]
        for entry in wallet.testIssuerEntries {
            let key = "\(entry.issuer.absoluteString)|\(entry.name)"
            if groups[key] == nil { order.append(key) }
            groups[key, default: []].append(entry)
        }
        return order.compactMap { key in
            guard let list = groups[key], let first = list.first else { return nil }
            return (id: key, issuer: first.issuer, name: first.name, entries: list)
        }
    }

    private func isExpanded(_ groupID: String) -> Binding<Bool> {
        Binding(
            get: { expandedTestIssuers.contains(groupID) },
            set: { if $0 { expandedTestIssuers.insert(groupID) } else { expandedTestIssuers.remove(groupID) } })
    }

    var body: some View {
        List {
            if !wallet.identityCredentialIssuers.isEmpty {
            Section {
                ForEach(wallet.identityCredentialIssuers, id: \.absoluteString) { issuer in
                    Button {
                        wallet.startIdentityCredential(issuer: issuer)
                        onStarted()
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(issuer.walletHost)
                                if wallet.isDeveloperIssuer(issuer) {
                                    Text("Added in Developer Settings")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            Spacer()
                            Image(systemName: "chevron.right")
                                .font(.footnote.weight(.semibold))
                                .foregroundStyle(.tertiary)
                                .accessibilityHidden(true)
                        }
                        .contentShape(.rect)
                    }
                    .buttonStyle(.plain)
                }
            } header: {
                Text("Issuer")
            } footer: {
                Text("You sign in at the issuer and approve which details are shared. Getting a new one replaces the identity credential you already have from the same issuer.")
            }
            }
            if !wallet.testIssuerEntries.isEmpty {
                Section {
                    // One row per issuer, closed at first: a test issuer can offer many credentials.
                    ForEach(testIssuerGroups, id: \.id) { group in
                        DisclosureGroup(isExpanded: isExpanded(group.id)) {
                            ForEach(group.entries) { entry in
                                Button {
                                    wallet.startTestIssuer(entry)
                                    onStarted()
                                } label: {
                                    HStack {
                                        Text(verbatim: entry.credentialName)
                                        Spacer()
                                        Image(systemName: "chevron.right")
                                            .font(.footnote.weight(.semibold))
                                            .foregroundStyle(.tertiary)
                                            .accessibilityHidden(true)
                                    }
                                    .contentShape(.rect)
                                }
                                .buttonStyle(.plain)
                            }
                        } label: {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(verbatim: group.name)
                                Text("\(group.issuer.walletHost) · \(group.entries.count) credentials")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                } header: {
                    Text("Test Issuer")
                } footer: {
                    Text("For interoperability testing only. The credential holds made-up data, and Keyring does not vouch for a test issuer. Turn these off in Settings > Developer.")
                }
            }
            if !wallet.walletInitiatedShortcuts.isEmpty {
                Section {
                    ForEach(wallet.walletInitiatedShortcuts) { shortcut in
                        Button {
                            wallet.startWalletInitiatedShortcut(shortcut)
                            onStarted()
                        } label: {
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(verbatim: shortcut.configurationId)
                                    Text(verbatim: shortcut.issuer.absoluteString.replacingOccurrences(of: "https://", with: ""))
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(2)
                                }
                                Spacer()
                                Image(systemName: "chevron.right")
                                    .font(.footnote.weight(.semibold))
                                    .foregroundStyle(.tertiary)
                                    .accessibilityHidden(true)
                            }
                            .contentShape(.rect)
                        }
                        .buttonStyle(.plain)
                        .swipeActions(edge: .trailing) {
                            Button("Delete", role: .destructive) {
                                wallet.removeWalletInitiatedShortcut(shortcut)
                            }
                        }
                    }
                } header: {
                    Text("Saved Shortcuts")
                } footer: {
                    Text("Added in Settings > Developer. Swipe left to remove.")
                }
            }
        }
        .navigationTitle("Identity Credential")
        .navigationBarTitleDisplayMode(.inline)
    }
}

#if DEBUG
#Preview {
    NavigationStack { IdentityCredentialIssuersView {} }
        .environment(WalletModel.preview())
}
#endif
