import Foundation
import UIKit

extension StoredCredential {
    var isExpired: Bool {
        guard let expiresAt else { return false }
        return expiresAt <= .now
    }

    /// Decodes a `picture` claim (`data:image/<jpeg|png|webp>;base64,...`) from the full SD-JWT
    /// (not the 1,000-char display-truncated `claims` map) so portraits render cleanly on cards and tables.
    var pictureImage: UIImage? {
        guard let dataURL = fullClaimString(named: "picture") else { return nil }
        return Self.decodeImageDataURL(dataURL)
    }

    /// Whether a claim row represents a `picture` image claim.
    func isPictureClaim(id: String, label: String, value: String) -> Bool {
        guard pictureImage != nil else { return false }
        let encoded = Base64URL.encode(Data("picture".utf8))
        return id == "raw:picture" || id == "n" + encoded || id == "raw:" + encoded
            || label.lowercased() == "picture"
            || value.lowercased().hasPrefix("data:image/")
    }

    private func fullClaimString(named target: String) -> String? {
        guard let parsed = try? ParsedSDJWT(sdJwt) else { return claims[target] }
        for disclosure in parsed.disclosures {
            guard let data = Base64URL.decode(disclosure),
                  let array = (try? JSONSerialization.jsonObject(with: data)) as? [Any],
                  array.count == 3,
                  let name = array[1] as? String, name == target,
                  let value = array[2] as? String
            else { continue }
            return value
        }
        if let parts = JWS.parse(parsed.issuerJWT), let value = parts.payload[target] as? String {
            return value
        }
        return claims[target]
    }

    private static func decodeImageDataURL(_ text: String) -> UIImage? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.utf8.count <= 700_000 else { return nil }
        let prefixes = [
            "data:image/jpeg;base64,",
            "data:image/jpg;base64,",
            "data:image/png;base64,",
            "data:image/webp;base64,",
        ]
        let lower = trimmed.lowercased()
        guard let prefix = prefixes.first(where: { lower.hasPrefix($0) }) else { return nil }
        let base64 = String(trimmed.dropFirst(prefix.count)).filter { !$0.isWhitespace }
        guard let data = Data(base64Encoded: base64), !data.isEmpty, data.count <= 512 * 1024 else { return nil }
        return UIImage(data: data)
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
