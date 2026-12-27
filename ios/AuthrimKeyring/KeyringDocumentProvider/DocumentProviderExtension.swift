import ExtensionKit
import IdentityDocumentServices
import IdentityDocumentServicesUI
import SwiftUI

@main
struct DocumentProviderExtension: IdentityDocumentProvider {
    var body: some IdentityDocumentRequestScene {
        ISO18013MobileDocumentRequestScene { context in
            VStack(spacing: 16) {
                Image(systemName: "person.text.rectangle")
                    .font(.system(size: 40))
                    .foregroundStyle(.secondary)
                Text("ISO 18013-5 Direct Request Unsupported")
                    .font(.headline)
                Text("Authrim Keyring answers OpenID4VP Digital Credentials API requests.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                Button("Close") { context.cancel() }
                    .buttonStyle(.borderedProminent)
            }
            .padding()
        }

        if #available(iOS 27.3, *) {
            OpenID4VPRawRequestScene { context in
                DCAPIPresentationView(context: context)
            }
        }
    }

    func performRegistrationUpdates() async {
        let credentials = (try? KeychainCredentialStore().loadAll()) ?? []
        await IdentityDocumentRegistrationSync.sync(credentials)
    }
}
