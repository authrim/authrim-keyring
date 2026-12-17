import SwiftUI

/// What the issuer said about a credential, when it is more than "valid": nothing is drawn for a
/// valid credential or one whose status is not known.
struct CredentialStatusLabel: View {
    let status: CredentialStatusValue?

    var body: some View {
        switch status {
        case .revoked:
            Label("Revoked by the issuer", systemImage: "xmark.octagon.fill")
        case .suspended:
            Label("Suspended by the issuer", systemImage: "pause.circle.fill")
        case .valid, nil:
            EmptyView()
        }
    }
}
