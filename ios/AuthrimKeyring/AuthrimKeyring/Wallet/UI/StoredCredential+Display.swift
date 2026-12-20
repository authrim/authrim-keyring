import CryptoKit
import Foundation
import ImageIO
import UIKit

private nonisolated final class CachedPictureImages: NSObject, @unchecked Sendable {
    let images: [String: UIImage]
    init(_ images: [String: UIImage]) { self.images = images }
}

private nonisolated enum PictureImageCache {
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

    nonisolated private static func isImageClaimKey(_ key: String) -> Bool {
        key == "picture" || key == "portrait"
            || key.hasSuffix(".picture") || key.hasSuffix(".portrait")
            || key.hasPrefix("picture#") || key.hasPrefix("portrait#")
            || key.contains(".picture#") || key.contains(".portrait#")
    }

    nonisolated private var hasPotentialImageClaim: Bool {
        claims.keys.contains(where: Self.isImageClaimKey)
    }

    /// Returns true when the given UI row corresponds to a `portrait` or `picture` claim key
    /// (used to render a loading placeholder while binary mdoc portraits decode asynchronously).
    func isPotentialImageRow(rowID: String, isMetadataDisplayRow: Bool) -> Bool {
        for key in claims.keys where Self.isImageClaimKey(key) {
            if isMetadataDisplayRow {
                let encoded = Base64URL.encode(Data(key.utf8))
                if rowID == "n" + encoded || rowID == "raw:" + encoded {
                    return true
                }
            } else if rowID == "raw:" + key {
                return true
            }
        }
        return false
    }

    nonisolated static func isEncodedImageDataURL(_ text: String) -> Bool {
        let lower = text.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return lower.hasPrefix("data:image/jpeg;base64,")
            || lower.hasPrefix("data:image/jpg;base64,")
            || lower.hasPrefix("data:image/png;base64,")
            || lower.hasPrefix("data:image/webp;base64,")
    }

    nonisolated var pictureCacheKeyString: String {
        "\(id.uuidString):\(sdJwt.utf8.count):\(sdJwt.prefix(32)):\(sdJwt.suffix(32))"
    }

    /// Returns cached decoded images synchronously without performing CBOR/image decoding on a cold
    /// cache miss. Returns `[:]` immediately when the credential has no image claims.
    var cachedPictureImagesByClaimName: [String: UIImage]? {
        guard hasPotentialImageClaim else { return [:] }
        return PictureImageCache.shared.object(forKey: pictureCacheKeyString as NSString)?.images
    }

    /// Decodes `picture` and/or `portrait` claims off the main actor and populates the cache.
    @concurrent
    nonisolated func loadPictureImagesByClaimName() async -> [String: UIImage] {
        decodeAndCachePictureImages()
    }

    /// Synchronous helper retained for unit tests and warm-cache callers.
    var pictureImagesByClaimName: [String: UIImage] {
        decodeAndCachePictureImages()
    }

    nonisolated private func decodeAndCachePictureImages() -> [String: UIImage] {
        guard hasPotentialImageClaim else { return [:] }
        let cacheKey = pictureCacheKeyString as NSString
        if let cached = PictureImageCache.shared.object(forKey: cacheKey) {
            return cached.images
        }
        var result: [String: UIImage] = [:]
        if isMdoc {
            for (name, payload) in MdocVerifier.imagePayloads(from: sdJwt) {
                switch payload {
                case .rawBytes(let data):
                    if let image = Self.decodeBoundedPortraitImage(data) {
                        result[name] = image
                    }
                case .dataURL(let dataURL):
                    if let image = Self.decodeImageDataURL(dataURL) {
                        result[name] = image
                    }
                }
            }
            for name in ["picture", "portrait"] where result[name] == nil {
                if let fallback = claims[name], let image = Self.decodeImageDataURL(fallback) {
                    result[name] = image
                }
            }
        } else {
            for (name, dataURL) in fullSDJWTImageClaimStrings() {
                if let image = Self.decodeImageDataURL(dataURL) {
                    result[name] = image
                }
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

    nonisolated private func fullSDJWTImageClaimStrings() -> [String: String] {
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

    nonisolated private static func decodeImageDataURL(_ text: String) -> UIImage? {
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
        guard let data = Data(base64Encoded: base64) else { return nil }
        return decodeBoundedPortraitImage(data)
    }

    nonisolated private static func decodeBoundedPortraitImage(_ data: Data) -> UIImage? {
        guard !data.isEmpty, data.count <= 512 * 1024 else { return nil }
        guard let source = CGImageSourceCreateWithData(data as CFData, nil),
              CGImageSourceGetCount(source) >= 1,
              let properties = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [String: Any],
              let width = properties[kCGImagePropertyPixelWidth as String] as? Int,
              let height = properties[kCGImagePropertyPixelHeight as String] as? Int,
              width > 0, height > 0, width <= 4096, height <= 4096,
              width * height <= 4_000_000
        else { return nil }
        let options: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceShouldCacheImmediately: true,
            kCGImageSourceThumbnailMaxPixelSize: 384,
        ]
        guard let cgImage = CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary) else {
            return nil
        }
        return UIImage(cgImage: cgImage)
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
