import Foundation

/// Trust anchors for credentials signed under an Authrim issuing CA: the roots come from the build
/// configuration (`WalletDeploymentConfig.authrimRoots`), never from a credential, offer or QR code.
/// It answers only for the configured credential types, so other issuers keep their own policies.
///
/// A root the user added in Settings > Developer is offered for that one issuer only, beside the
/// build's roots. The certificate must still name the issuer's host (`IssuerX509Verifier`), so such
/// a root cannot vouch for another issuer's credentials.
nonisolated struct AuthrimCATrustSource: IssuerCertificateTrustSource {
    /// The administrator credential type of Authrim.
    static let adminVCT = "https://authrim.com/credentials/admin/v1"
    /// The end-user identity credential type of Authrim. Trusted for its signature only: it is never
    /// an administrator credential (see `adminVCT`, the only type sign-in and presentation accept).
    static let identityVCT = "https://authrim.com/credentials/identity/v1"

    let roots: [Data]
    let vcts: Set<String>
    let developerIssuers: DeveloperIssuerRegistry?

    init(
        roots: [Data],
        vcts: Set<String> = [AuthrimCATrustSource.adminVCT, AuthrimCATrustSource.identityVCT],
        developerIssuers: DeveloperIssuerRegistry? = nil
    ) {
        self.roots = roots
        self.vcts = vcts
        self.developerIssuers = developerIssuers
    }

    func supports(issuer: URL, vct: String) -> Bool {
        !roots.isEmpty && vcts.contains(vct)
    }

    func trustedRoots(for chainDER: [Data], issuer: URL, vct: String) async throws -> [Data] {
        guard supports(issuer: issuer, vct: vct) else { throw WalletError.unsupportedIssuerCertificateTrust }
        return roots + (developerIssuers?.roots(forIssuer: issuer) ?? [])
    }
}
