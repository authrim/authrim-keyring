import SwiftUI

/// The same failures for a credential the person asked for from the wallet (no offer link and no
/// one-time code): where the offer wording would be wrong, it says what is true here instead.
extension WalletError {
    func title(walletInitiated: Bool) -> LocalizedStringKey {
        guard walletInitiated else { return title }
        switch self {
        case .offerRejected, .offerConsumed: return "The Credential Could Not Be Received"
        default: return title
        }
    }

    func message(walletInitiated: Bool) -> LocalizedStringKey {
        guard walletInitiated else { return message }
        switch self {
        case .authorizationDenied:
            return "Sign-in or approval was not completed. Nothing was saved. You can try again."
        case .unsupportedKeyAttestation:
            return "This issuer requires key attestation that Keyring cannot provide yet. Nothing was saved."
        case .unsupportedCredentialEncryption:
            return "This issuer requires credential encryption that Keyring cannot provide yet. Nothing was saved."
        case .unsupportedIssuerCertificateTrust:
            return "This issuer requires a trusted certificate provider that Keyring does not have. Nothing was saved. Contact the issuer."
        case .invalidIssuer:
            return "The issuer’s information is inconsistent, so Keyring stopped. Nothing was saved. Contact the issuer."
        case .offerRejected, .offerConsumed:
            return "The issuer finished signing you in but did not complete the credential. Nothing was saved. Start again."
        case .invalidCredential:
            return "The issued credential failed verification, so it was not saved. Try again, or contact the issuer if it keeps happening."
        case .storage:
            return "The credential could not be saved on this iPhone. Try again."
        default:
            return message
        }
    }

    /// Nothing single-use is spent when the person starts from the wallet, so starting again can work.
    func canRetry(walletInitiated: Bool) -> Bool {
        guard walletInitiated else { return canRetry }
        switch self {
        case .offerRejected, .offerConsumed, .invalidCredential: return true
        default: return canRetry
        }
    }
}
