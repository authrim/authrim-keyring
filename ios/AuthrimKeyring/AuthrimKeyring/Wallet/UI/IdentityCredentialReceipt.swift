import SwiftUI

/// Shown after an identity credential is stored. It has no confirmation code to compare with an
/// admin console: the person signed in and approved the claims at the issuer themselves.
struct IdentityCredentialReceipt: View {
    let credential: StoredCredential
    let onDone: () -> Void

    var body: some View {
        ScrollView {
            VStack(spacing: 20) {
                Image(systemName: "checkmark.seal.fill")
                    .font(.system(size: 56))
                    .foregroundStyle(.green)
                    .accessibilityHidden(true)
                VStack(spacing: 6) {
                    Text("Credential Received")
                        .font(.title2.bold())
                    Text(credential.credentialName)
                        .font(.headline)
                    Text(credential.issuer.walletHost)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                .multilineTextAlignment(.center)

                VStack(alignment: .leading, spacing: 10) {
                    ForEach(rows) { claim in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(claim.direction.isolate(claim.label))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text(CredentialTextDirection.auto.isolate(claim.value))
                                .font(.body)
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding()
                .background(.fill.tertiary, in: .rect(cornerRadius: 16))

                Text("Getting this credential again from the same issuer replaces this one.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            .padding()
        }
        .safeAreaInset(edge: .bottom) {
            Button(action: onDone) {
                Text("Done").frame(maxWidth: .infinity, minHeight: 32)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .padding()
            .background(.bar)
        }
    }

    /// Labels from the issuer's metadata, values as the card shows them.
    private var rows: [CredentialDisplayClaim] {
        let stored = credential.credentialDisplay?.claimDisplays ?? credential.sortedClaims.map {
            CredentialDisplayClaim(id: "raw:" + $0.name, label: $0.name, value: $0.value,
                                   description: nil, direction: .auto)
        }
        return stored.map {
            CredentialDisplayClaim(
                id: $0.id, label: $0.label, value: credential.displayValue(claimID: $0.id, value: $0.value),
                description: $0.description, direction: $0.direction)
        }
    }
}
