import Foundation

/// The `status.status_list` claim of a credential's issuer-signed JWT: where its issuer's Token
/// Status List is and which entry of it is this credential's.
nonisolated struct StatusReference: Sendable, Equatable {
    static let maxURILength = 2048
    static let maxIndex = 1 << 30

    let index: Int
    let uri: URL

    /// Reads the reference of a stored credential. Throws the reason it cannot be used: no reference
    /// (`noReference`), or one that is malformed or points anywhere but the issuer's own host
    /// (`badReference`). `status` is never selectively disclosed, so it is in the signed JWT itself.
    static func of(_ credential: StoredCredential) throws -> StatusReference {
        if credential.isMdoc {
            return try ofMdoc(credential)
        }
        guard let parsed = try? ParsedSDJWT(credential.sdJwt), let parts = JWS.parse(parsed.issuerJWT) else {
            throw CredentialStatusUnknownReason.badReference("the credential cannot be read")
        }
        guard let status = parts.payload["status"] else { throw CredentialStatusUnknownReason.noReference }
        guard let object = status as? [String: Any], let list = object["status_list"] as? [String: Any] else {
            throw CredentialStatusUnknownReason.noReference
        }
        guard let number = list["idx"] as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
              let index = Int(exactly: number.doubleValue), (0...maxIndex).contains(index),
              number.doubleValue == Double(index)
        else { throw CredentialStatusUnknownReason.badReference("idx is not a usable index") }
        guard let text = list["uri"] as? String, text.utf8.count <= maxURILength, let uri = URL(string: text) else {
            throw CredentialStatusUnknownReason.badReference("uri is not a URL")
        }
        guard (parts.payload["iss"] as? String) == credential.issuer.absoluteString else {
            throw CredentialStatusUnknownReason.badReference("the credential names another issuer")
        }
        guard isOnIssuerHost(uri, issuer: credential.issuer) else {
            throw CredentialStatusUnknownReason.badReference("uri is not https on the issuer's host")
        }
        return StatusReference(index: index, uri: uri)
    }

    private static func ofMdoc(_ credential: StoredCredential) throws -> StatusReference {
        guard let raw = Base64URL.decode(credential.sdJwt),
              let issuerSigned = try? CBORDecoder.decode(raw),
              let issuerAuthRaw = issuerSigned["issuerAuth"],
              let issuerAuth = try? COSE.parseSign1(issuerAuthRaw),
              let payloadBytes = issuerAuth.payload,
              let msoOuter = try? CBORDecoder.decode(payloadBytes),
              let msoBytes = msoOuter.requiredTag(24)?.bytesValue,
              let mso = try? CBORDecoder.decode(msoBytes)
        else {
            throw CredentialStatusUnknownReason.badReference("the mdoc credential cannot be read")
        }
        guard let status = mso["status"] else { throw CredentialStatusUnknownReason.noReference }
        guard let list = status["status_list"] else { throw CredentialStatusUnknownReason.noReference }
        guard let idxU64 = list["idx"]?.uint64Value,
              idxU64 <= UInt64(maxIndex),
              let index = Int(exactly: idxU64)
        else {
            throw CredentialStatusUnknownReason.badReference("idx is not a usable index")
        }
        guard let text = list["uri"]?.textValue, text.utf8.count <= maxURILength, let uri = URL(string: text) else {
            throw CredentialStatusUnknownReason.badReference("uri is not a URL")
        }
        guard isOnIssuerHost(uri, issuer: credential.issuer) else {
            throw CredentialStatusUnknownReason.badReference("uri is not https on the issuer's host")
        }
        return StatusReference(index: index, uri: uri)
    }

    /// https, no user info, query or fragment, and the issuer's host and port exactly (host case aside).
    static func isOnIssuerHost(_ uri: URL, issuer: URL) -> Bool {
        guard uri.scheme?.lowercased() == "https", issuer.scheme?.lowercased() == "https",
              let host = uri.host?.lowercased(), let issuerHost = issuer.host?.lowercased(), host == issuerHost,
              (uri.port ?? 443) == (issuer.port ?? 443),
              uri.user == nil, uri.password == nil, uri.fragment == nil, uri.query == nil
        else { return false }
        return true
    }
}

extension CredentialStatusUnknownReason: Error {}
