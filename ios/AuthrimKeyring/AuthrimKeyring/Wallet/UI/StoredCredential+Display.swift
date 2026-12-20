import CryptoKit
import Foundation
import UIKit

private final class CachedPictureImages: NSObject {
    let images: [String: UIImage]
    init(_ images: [String: UIImage]) { self.images = images }
}

private enum PictureImageCache {
    static let shared: NSCache<NSString, CachedPictureImages> = {
        let cache = NSCache<NSString, CachedPictureImages>()
        cache.countLimit = 32
        return cache
    }()
}

extension StoredCredential {
    var isExpired: Bool {
        guard let expiresAt else { return false }
        return expiresAt <= .now
    }

    private var hasPotentialImageClaim: Bool {
        claims.keys.contains { key in
            key == "picture" || key == "portrait"
                || key.hasSuffix(".picture") || key.hasSuffix(".portrait")
        }
    }

    /// Decodes `picture` and/or `portrait` claims (`data:image/<jpeg|png|webp>;base64,...`) in a
    /// single credential parse, keyed by the exact claim name (including namespace-qualified mdoc
    /// names such as `org.iso.18013.5.1.portrait`) that supplied each valid image.
    /// Skips parsing when no image claim is present and caches decoded images per credential.
    var pictureImagesByClaimName: [String: UIImage] {
        guard hasPotentialImageClaim else { return [:] }
        let cacheKey = "\(id.uuidString):\(sdJwt.utf8.count):\(sdJwt.prefix(32)):\(sdJwt.suffix(32))" as NSString
        if let cached = PictureImageCache.shared.object(forKey: cacheKey) {
            return cached.images
        }
        var result: [String: UIImage] = [:]
        for (name, dataURL) in fullImageClaimStrings() {
            if let image = Self.decodeImageDataURL(dataURL) {
                result[name] = image
            }
        }
        PictureImageCache.shared.setObject(CachedPictureImages(result), forKey: cacheKey)
        return result
    }

    /// Primary decoded `picture` or `portrait` image for card display.
    var pictureImage: UIImage? {
        primaryPictureImage(in: pictureImagesByClaimName)
    }

    func primaryPictureImage(in images: [String: UIImage]) -> UIImage? {
        if let direct = images["picture"] ?? images["portrait"] { return direct }
        return images.keys.sorted().first.flatMap { images[$0] }
    }

    /// Returns the decoded image for a specific claim row only when that claim's stable ID matches
    /// a claim that actually supplied a valid image in `resolved`.
    func pictureImage(
        forRowID id: String,
        label: String,
        in resolved: [String: UIImage],
        isMetadataDisplayRow: Bool
    ) -> UIImage? {
        guard !resolved.isEmpty else { return nil }
        for (name, image) in resolved {
            if isMetadataDisplayRow {
                let encoded = Base64URL.encode(Data(name.utf8))
                if id == "n" + encoded || id == "raw:" + encoded {
                    return image
                }
            } else if id == "raw:" + name {
                return image
            }
        }
        return nil
    }

    private func fullImageClaimStrings() -> [String: String] {
        if isMdoc {
            var found = MdocVerifier.imageDataURLs(from: sdJwt)
            for name in ["picture", "portrait"] where found[name] == nil {
                if let fallback = claims[name] { found[name] = fallback }
            }
            return found
        }
        var found: [String: String] = [:]
        if let parsed = try? ParsedSDJWT(sdJwt), let parts = JWS.parse(parsed.issuerJWT) {
            // Only inspect top-level `_sd` disclosures so nested claims (e.g. representative.portrait)
            // never override the holder's top-level picture/portrait.
            let topLevelDigests = Set((parts.payload["_sd"] as? [String]) ?? [])
            for disclosure in parsed.disclosures {
                let digest = Base64URL.encode(Data(SHA256.hash(data: Data(disclosure.utf8))))
                guard topLevelDigests.contains(digest) else { continue }
                guard let data = Base64URL.decode(disclosure),
                      let array = (try? JSONSerialization.jsonObject(with: data)) as? [Any],
                      array.count == 3,
                      let name = array[1] as? String,
                      (name == "picture" || name == "portrait"),
                      found[name] == nil,
                      let value = array[2] as? String
                else { continue }
                found[name] = value
            }
            for name in ["picture", "portrait"] where found[name] == nil {
                if let value = parts.payload[name] as? String { found[name] = value }
            }
        }
        for name in ["picture", "portrait"] where found[name] == nil {
            if let fallback = claims[name] { found[name] = fallback }
        }
        return found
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
