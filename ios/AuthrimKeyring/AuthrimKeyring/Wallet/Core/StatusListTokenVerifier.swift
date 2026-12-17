import Foundation

/// A Token Status List that passed every check, with its bits ready to read.
nonisolated struct VerifiedStatusList: Sendable {
    let bytes: [UInt8]
    let bits: Int
    let issuedAt: Date
    let expiresAt: Date
    /// The refresh interval the issuer asks for, already bounded.
    let ttl: TimeInterval
}

/// Verifies a `statuslist+jwt` before anything in it is believed. The signing key is trusted the way
/// the credential's own is: a credential type with a certificate trust policy (the Authrim types, the
/// EUDI test types) needs an `x5c` chain anchored in that policy's roots and naming the issuer; any
/// other type uses the key the issuer's `jwt-vc-issuer` metadata publishes for the token's `kid`.
nonisolated enum StatusListTokenVerifier {
    static let tokenType = "statuslist+jwt"
    static let clockSkew: TimeInterval = 300
    static let defaultTTL: TimeInterval = 300
    static let minTTL: TimeInterval = 60
    static let maxTTL: TimeInterval = 24 * 3600

    static func verify(
        token: String, uri: URL, issuer: URL, vct: String,
        trust: (any IssuerCertificateTrustSource)?, http: WalletHTTP, now: Date
    ) async throws -> VerifiedStatusList {
        guard let parts = JWS.parse(token) else { throw invalid("the token is not a JWT") }
        guard (parts.header["alg"] as? String) == "ES256" else { throw invalid("the token is not signed with ES256") }
        guard (parts.header["typ"] as? String) == tokenType else { throw invalid("the token has the wrong type") }
        guard parts.header["crit"] == nil else { throw invalid("the token needs an unsupported extension") }

        let claims = parts.payload
        guard (claims["sub"] as? String) == uri.absoluteString else { throw invalid("sub is not the list address") }
        guard (claims["iss"] as? String) == issuer.absoluteString else { throw invalid("iss is not the credential's issuer") }
        guard let iat = number(claims["iat"]), let exp = number(claims["exp"]) else { throw invalid("iat or exp is missing") }
        let issuedAt = Date(timeIntervalSince1970: iat)
        let expiresAt = Date(timeIntervalSince1970: exp)
        guard issuedAt <= now.addingTimeInterval(clockSkew) else { throw invalid("iat is in the future") }
        guard expiresAt > now, expiresAt > issuedAt else { throw invalid("the token has expired") }
        if let raw = claims["nbf"] {
            guard let nbf = number(raw), Date(timeIntervalSince1970: nbf) <= now.addingTimeInterval(clockSkew) else {
                throw invalid("nbf is not valid yet or malformed")
            }
        }
        var ttl = defaultTTL
        if let raw = claims["ttl"] {
            guard let value = number(raw), value > 0 else { throw invalid("ttl is malformed") }
            ttl = min(max(value, minTTL), maxTTL)
        }
        guard let list = claims["status_list"] as? [String: Any], let lst = list["lst"] as? String,
              let bits = (list["bits"] as? NSNumber).flatMap({ CFGetTypeID($0) == CFBooleanGetTypeID() ? nil : Int(exactly: $0.doubleValue) }),
              StatusListDecoder.validBits.contains(bits)
        else { throw invalid("status_list is malformed") }

        let key = try await signingKey(of: parts, issuer: issuer, vct: vct, trust: trust, http: http, now: now)
        guard let publicKey = key.cryptoKey, JWS.verifyES256(parts, with: publicKey) else {
            throw invalid("the signature is not valid")
        }
        do {
            return VerifiedStatusList(
                bytes: try StatusListDecoder.bytes(fromEncoded: lst), bits: bits,
                issuedAt: issuedAt, expiresAt: expiresAt, ttl: ttl)
        } catch let failure as StatusListDecoder.Failure {
            throw invalid(failure.reason)
        }
    }

    // MARK: Signing key

    private static func signingKey(
        of parts: JWS.Parts, issuer: URL, vct: String, trust: (any IssuerCertificateTrustSource)?,
        http: WalletHTTP, now: Date
    ) async throws -> PublicJWK {
        if let trust, trust.supports(issuer: issuer, vct: vct) {
            guard let chain = IssuerX509Verifier.certificateChain(header: parts.header) else {
                throw invalid("the token carries no usable x5c chain")
            }
            do {
                let roots = try await trust.trustedRoots(for: chain, issuer: issuer, vct: vct)
                return try IssuerX509Verifier.trustedLeafKey(
                    issuer: issuer, chainDER: chain, trustedRootDER: roots, now: now)
            } catch {
                throw invalid("the signing certificate is not trusted")
            }
        }
        guard let kid = parts.header["kid"] as? String, !kid.isEmpty else { throw invalid("the token names no signing key") }
        guard let url = IssuerMetadata.wellKnownURL(for: issuer, suffix: "jwt-vc-issuer") else {
            throw invalid("the issuer key URL cannot be built")
        }
        let metadata: [String: Any]
        do { metadata = try await http.getJSON(url, origin: issuer) } catch { throw CredentialStatusUnknownReason.fetchFailed("the issuer keys could not be read") }
        guard (metadata["issuer"] as? String) == issuer.absoluteString,
              let keys = (metadata["jwks"] as? [String: Any])?["keys"] as? [[String: Any]]
        else { throw invalid("the issuer key set does not belong to this issuer") }
        let candidates = keys.compactMap { PublicJWK(from: $0) }.filter { $0.kid == kid }
        guard candidates.count == 1, let key = candidates.first,
              (key.alg ?? "ES256") == "ES256", key.use == nil || key.use == "sig"
        else { throw invalid("the issuer publishes no single key for this token") }
        return key
    }

    private static func invalid(_ text: String) -> CredentialStatusUnknownReason { .invalidList(text) }

    private static func number(_ value: Any?) -> TimeInterval? {
        guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID() else { return nil }
        let double = number.doubleValue
        return double.isFinite ? double : nil
    }
}
