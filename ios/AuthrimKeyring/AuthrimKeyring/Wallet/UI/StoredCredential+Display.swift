import Foundation

extension StoredCredential {
    var isExpired: Bool {
        guard let expiresAt else { return false }
        return expiresAt <= .now
    }

    /// Claims in a stable order for the detail view.
    var sortedClaims: [(name: String, value: String)] {
        claims.sorted { $0.key.localizedStandardCompare($1.key) == .orderedAscending }
            .map { (name: $0.key, value: $0.value) }
    }

    /// The name and email, when the credential has them, for the one-line summary on a card.
    var summary: String? {
        if isIdentityCredential {
            let values = [identityHolderName, claims["email"]].compactMap { $0 }.filter { !$0.isEmpty }
            return values.isEmpty ? nil : values.joined(separator: " · ")
        }
        let wanted = ["name", "email"]
        // In a fixed order, so a credential with both "Name" and "name" shows the same one each time.
        let values = wanted.compactMap { key in
            sortedClaims.first { $0.name.lowercased() == key }?.value
        }
        return values.isEmpty ? nil : values.joined(separator: " · ")
    }

    /// The name an identity credential carries (any of the parts may be absent), in the person's language.
    var identityHolderName: String? {
        IdentityCredential.holderName(given: claims["given_name"], family: claims["family_name"])
    }

    /// Whether a home search matches this credential.
    func matches(search: String) -> Bool {
        let text = search.trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty else { return true }
        return ([credentialName, issuer.walletHost, issuerDisplayName ?? ""] + claims.values)
            .contains { $0.localizedStandardContains(text) }
    }
}
