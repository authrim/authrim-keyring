import SwiftUI

/// Where to get an identity credential from: the issuers this build can use. There is no offer link for
/// it, so the wallet starts the request itself, and the person signs in and approves at the issuer.
struct IdentityCredentialIssuersView: View {
    @Environment(WalletModel.self) private var wallet
    let onStarted: () -> Void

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
                    ForEach(wallet.testIssuerEntries) { entry in
                        Button {
                            wallet.startTestIssuer(entry)
                            onStarted()
                        } label: {
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(entry.name)
                                    Text(verbatim: "\(entry.credentialName) · \(entry.issuer.walletHost)")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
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
                    Text("Test Issuer")
                } footer: {
                    Text("For interoperability testing only. The credential holds made-up data, and Keyring does not vouch for a test issuer. Turn these off in Settings.")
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
