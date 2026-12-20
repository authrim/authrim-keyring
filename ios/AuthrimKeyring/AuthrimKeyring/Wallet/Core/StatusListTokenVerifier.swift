import CryptoKit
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
        trust: (any IssuerCertificateTrustSource)?, http: WalletHTTP, now: Date,
        requireCertificateTrust: Bool = false,
        allowOptionalIssAndExp: Bool = false
    ) async throws -> VerifiedStatusList {
        guard let parts = JWS.parse(token) else { throw invalid("the token is not a JWT") }
        guard (parts.header["alg"] as? String) == "ES256" else { throw invalid("the token is not signed with ES256") }
        guard (parts.header["typ"] as? String) == tokenType else { throw invalid("the token has the wrong type") }
        guard parts.header["crit"] == nil else { throw invalid("the token needs an unsupported extension") }

        let claims = parts.payload
        guard (claims["sub"] as? String) == uri.absoluteString else { throw invalid("sub is not the list address") }
        if allowOptionalIssAndExp {
            if let rawIss = claims["iss"] {
                guard (rawIss as? String) == issuer.absoluteString else { throw invalid("iss is not the credential's issuer") }
            }
        } else {
            guard (claims["iss"] as? String) == issuer.absoluteString else { throw invalid("iss is not the credential's issuer") }
        }
        guard let iat = number(claims["iat"]) else { throw invalid("iat or exp is missing") }
        let issuedAt = Date(timeIntervalSince1970: iat)
        let expiresAt: Date
        if let rawExp = claims["exp"] {
            guard let exp = number(rawExp) else { throw invalid("iat or exp is missing") }
            expiresAt = Date(timeIntervalSince1970: exp)
        } else if allowOptionalIssAndExp {
            expiresAt = issuedAt.addingTimeInterval(maxTTL)
        } else {
            throw invalid("iat or exp is missing")
        }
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

        let key = try await signingKey(
            of: parts, issuer: issuer, vct: vct, trust: trust, http: http, now: now,
            requireCertificateTrust: requireCertificateTrust)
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
        http: WalletHTTP, now: Date, requireCertificateTrust: Bool = false
    ) async throws -> PublicJWK {
        if let trust, (requireCertificateTrust ? trust.supportsMdoc(issuer: issuer, docType: vct) : trust.supports(issuer: issuer, vct: vct)) {
            guard let chain = IssuerX509Verifier.certificateChain(header: parts.header) else {
                throw invalid("the token carries no usable x5c chain")
            }
            do {
                if requireCertificateTrust {
                    let roots = try await trust.trustedRootsForMdoc(for: chain, issuer: issuer, docType: vct)
                    let dsKey = try MdocVerifier.trustedDocumentSignerKey(
                        chainDER: chain, trustedRootDER: roots, now: now)
                    guard let jwk = PublicJWK(x963: dsKey.x963Representation) else {
                        throw invalid("the signing certificate key is not usable")
                    }
                    return jwk
                }
                let roots = try await trust.trustedRoots(for: chain, issuer: issuer, vct: vct)
                return try IssuerX509Verifier.trustedLeafKey(
                    issuer: issuer, chainDER: chain, trustedRootDER: roots, now: now)
            } catch {
                throw invalid("the signing certificate is not trusted")
            }
        }
        if requireCertificateTrust {
            throw invalid("no certificate trust policy is configured for this status list")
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

    /// Verifies a `statuslist+cwt` Token Status List (draft-ietf-oauth-status-list §5.2) for `mso_mdoc`.
    static func verifyCWT(
        data: Data, uri: URL, issuer: URL, vct: String,
        trust: (any IssuerCertificateTrustSource)?, now: Date
    ) async throws -> VerifiedStatusList {
        guard let decoded = try? CBORDecoder.decode(data) else {
            throw invalid("the CWT status list could not be decoded")
        }
        // RFC 8392 §6: when the outer CWT tag (61) is present, it MUST wrap a COSE tag (18 for COSE_Sign1).
        let coseRaw: CBORValue
        if case .tag(61, let box) = decoded {
            guard case .tag(18, _) = box.value else {
                throw invalid("the tagged CWT status list must wrap COSE_Sign1 tag 18")
            }
            coseRaw = box.value
        } else {
            coseRaw = decoded
        }
        guard let cose = try? COSE.parseSign1(
            coseRaw,
            supportedCriticalHeaders: [Int64(COSE.headerAlg), 16, Int64(COSE.headerX5Chain)]
        ) else {
            throw invalid("the CWT status list is not a COSE_Sign1")
        }
        guard cose.protectedHeaders[COSE.headerAlg]?.intValue == Int64(COSE.algES256) else {
            throw invalid("the CWT status list is not signed with ES256")
        }
        guard cose.protectedHeaders[16]?.textValue == "application/statuslist+cwt" else {
            throw invalid("the CWT status list has the wrong type")
        }
        guard !cose.x5chain.isEmpty else {
            throw invalid("the CWT status list has no x5chain")
        }
        guard let trust, trust.supportsMdoc(issuer: issuer, docType: vct) else {
            throw invalid("no certificate trust policy is configured for this mdoc status list")
        }
        let signingKey: P256.Signing.PublicKey
        do {
            let roots = try await trust.trustedRootsForMdoc(for: cose.x5chain, issuer: issuer, docType: vct)
            signingKey = try MdocVerifier.trustedDocumentSignerKey(
                chainDER: cose.x5chain, trustedRootDER: roots, now: now)
        } catch {
            throw invalid("the CWT status list certificate is not trusted")
        }
        guard COSE.verifyES256(cose, key: signingKey), let payload = cose.payload,
              let claims = try? CBORDecoder.decode(payload)
        else {
            throw invalid("the CWT status list signature is invalid")
        }
        if let rawIss = claims[1] {
            guard rawIss.textValue == issuer.absoluteString else {
                throw invalid("CWT status list iss is not the credential's issuer")
            }
        }
        guard claims[2]?.textValue == uri.absoluteString else {
            throw invalid("CWT status list sub is not the list address")
        }
        guard let iatRaw = claims[6], let iatSec = cborNumericDate(iatRaw) else {
            throw invalid("CWT status list is missing iat")
        }
        let issuedAt = Date(timeIntervalSince1970: iatSec)
        guard issuedAt <= now.addingTimeInterval(clockSkew) else {
            throw invalid("CWT status list iat is in the future")
        }
        if let rawNbf = claims[5] {
            guard let nbfSec = cborNumericDate(rawNbf) else {
                throw invalid("CWT status list nbf is malformed")
            }
            let notBefore = Date(timeIntervalSince1970: nbfSec)
            guard notBefore <= now.addingTimeInterval(clockSkew) else {
                throw invalid("CWT status list is not yet valid")
            }
        }
        let expiresAt: Date
        if let rawExp = claims[4] {
            guard let expSec = cborNumericDate(rawExp) else {
                throw invalid("CWT status list exp is malformed")
            }
            expiresAt = Date(timeIntervalSince1970: expSec)
        } else {
            expiresAt = issuedAt.addingTimeInterval(maxTTL)
        }
        guard expiresAt > issuedAt, expiresAt > now else {
            throw invalid("CWT status list has expired or has an invalid validity window")
        }
        let rawTTL: TimeInterval
        if let rawTtlValue = claims[65534] {
            guard let ttlSec = rawTtlValue.intValue, ttlSec > 0 else {
                throw invalid("CWT status list ttl is malformed")
            }
            rawTTL = TimeInterval(ttlSec)
        } else {
            rawTTL = defaultTTL
        }
        let ttl = min(max(rawTTL, minTTL), maxTTL)

        guard let sl = claims[65533],
              let bitsInt64 = sl["bits"]?.intValue,
              let bits = Int(exactly: bitsInt64),
              StatusListDecoder.validBits.contains(bits),
              let lstBytes = sl["lst"]?.bytesValue
        else {
            throw invalid("CWT status_list claim is malformed")
        }
        let bytes: [UInt8]
        do {
            bytes = try StatusListDecoder.bytes(fromEncoded: Base64URL.encode(lstBytes))
        } catch let failure as StatusListDecoder.Failure {
            throw invalid(failure.reason)
        }
        return VerifiedStatusList(bytes: bytes, bits: bits, issuedAt: issuedAt, expiresAt: expiresAt, ttl: ttl)
    }

    private static func invalid(_ text: String) -> CredentialStatusUnknownReason { .invalidList(text) }

    private static func cborNumericDate(_ value: CBORValue) -> TimeInterval? {
        switch value {
        case .unsigned(let u):
            let double = Double(u)
            return double.isFinite ? double : nil
        case .negative(let n):
            let double = Double(n)
            return double.isFinite ? double : nil
        case .double(let double):
            return double.isFinite ? double : nil
        default:
            return nil
        }
    }

    private static func number(_ value: Any?) -> TimeInterval? {
        guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID() else { return nil }
        let double = number.doubleValue
        return double.isFinite ? double : nil
    }
}
