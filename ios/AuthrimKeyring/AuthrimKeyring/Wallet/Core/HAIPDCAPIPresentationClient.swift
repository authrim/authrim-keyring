import CryptoKit
import Foundation
import Security

/// Protocol mode of an OpenID4VP 1.0 Digital Credentials API request.
nonisolated enum HAIPDCAPIProtocol: String, Sendable, Equatable {
    case unsignedV1 = "openid4vp-v1-unsigned"
    case signedV1 = "openid4vp-v1-signed"
    case multisignedV1 = "openid4vp-v1-multisigned"
}

/// A validated OpenID4VP 1.0 + HAIP 1.0 Digital Credentials API (`dc_api.jwt`) presentation request.
nonisolated struct HAIPDCAPIPresentationRequest: Sendable, Identifiable {
    let id = UUID()
    let exchangeProtocol: HAIPDCAPIProtocol
    /// Serialized web origin without `origin:` prefix (e.g. `https://www.certification.openid.net`).
    let origin: String
    let verifierHost: String
    let clientID: String?
    let nonce: String
    let state: String?
    let expiresAt: Date?
    let encryptionKey: PublicJWK
    let encryptionKeyID: String?
    let enc: String
    var answers: [HAIPPresentationAnswer]

    func answering(queryID: String, with chosen: StoredCredential) -> HAIPDCAPIPresentationRequest {
        var copy = self
        if let index = copy.answers.firstIndex(where: { $0.id == queryID }) {
            copy.answers[index] = copy.answers[index].answering(with: chosen)
        }
        return copy
    }
}

/// Answers OpenID4VP 1.0 + HAIP 1.0 Digital Credentials API (`dc_api.jwt`) presentation requests
/// (`openid4vp-v1-unsigned`, `openid4vp-v1-signed`, and `openid4vp-v1-multisigned`) for both
/// SD-JWT VC (`aud: "origin:<origin>"`) and ISO/IEC 18013-5 mdoc (`OpenID4VPDCAPIHandover`).
nonisolated final class HAIPDCAPIPresentationClient: Sendable {
    private static let clockSkew: TimeInterval = 60
    private static let refusedCommonMembers: Set<String> = [
        "redirect_uri",
        "response_uri",
        "transaction_data",
        "presentation_definition",
        "presentation_definition_uri",
        "scope",
        "request_uri",
    ]

    private let roots: [Data]
    private let developerIssuers: DeveloperIssuerRegistry?
    private let now: @Sendable () -> Date
    private let sign: @Sendable (String, Data, String) throws -> Data

    init(
        roots: [Data] = [],
        developerIssuers: DeveloperIssuerRegistry? = nil,
        now: @escaping @Sendable () -> Date = { Date() },
        sign: @escaping @Sendable (String, Data, String) throws -> Data = { tag, message, reason in
            try HolderKey.sign(tag: tag, message: message, reason: reason)
        }
    ) {
        self.roots = roots
        self.developerIssuers = developerIssuers
        self.now = now
        self.sign = sign
    }

    private func trustedRoots(for host: String) -> [Data] {
        roots + (developerIssuers?.roots(forVerifierHost: host) ?? [])
    }

    /// Canonical web origin (`scheme://host[:nonDefaultPort]`) from the OS-verified website URL.
    static func canonicalOrigin(from url: URL) throws -> (origin: String, host: String) {
        guard let scheme = url.scheme?.lowercased(), scheme == "https",
              let host = url.host?.lowercased(), !host.isEmpty
        else {
            throw WalletError.invalidRequest("The requesting website origin must be HTTPS.")
        }
        if let port = url.port, port != 443 {
            return ("\(scheme)://\(host):\(port)", host)
        }
        return ("\(scheme)://\(host)", host)
    }

    // MARK: - Preview & Validate

    func preview(
        requestData: Data,
        exchangeProtocol: HAIPDCAPIProtocol,
        originURL: URL?,
        credentials: [StoredCredential]
    ) throws -> HAIPDCAPIPresentationRequest {
        guard let originURL else {
            throw WalletError.invalidRequest("The requesting website origin is missing.")
        }
        let (origin, host) = try Self.canonicalOrigin(from: originURL)
        let current = now()

        let payload: [String: Any]
        let verifiedClientID: String?

        switch exchangeProtocol {
        case .unsignedV1:
            guard let json = try? JSONSerialization.jsonObject(with: requestData) as? [String: Any] else {
                throw WalletError.invalidRequest("The unsigned DC API request is not valid JSON.")
            }
            if json["request"] != nil {
                throw WalletError.invalidRequest("An unsigned DC API request must not wrap a signed request object.")
            }
            // OpenID4VP 1.0 Appendix A.3.1: unsigned DC API requests MUST ignore client_id and
            // expected_origins (the browser-provided origin is authoritative).
            payload = json
            verifiedClientID = nil

        case .signedV1:
            let anchorRoots = trustedRoots(for: host)
            guard !anchorRoots.isEmpty else {
                throw WalletError.untrustedVerifier("No trusted certificate authority is configured for \(host).")
            }
            let jwt = try extractCompactRequestJWT(from: requestData)
            guard let parts = JWS.parse(jwt) else {
                throw WalletError.invalidRequest("The signed DC API request object is malformed.")
            }
            verifiedClientID = try verifySignedHeaderAndSignature(
                parts: parts,
                payload: parts.payload,
                host: host,
                roots: anchorRoots,
                now: current)
            payload = parts.payload

        case .multisignedV1:
            let anchorRoots = trustedRoots(for: host)
            guard !anchorRoots.isEmpty else {
                throw WalletError.untrustedVerifier("No trusted certificate authority is configured for \(host).")
            }
            let (verifiedPayload, cid) = try verifyMultisignedRequest(
                from: requestData,
                host: host,
                roots: anchorRoots,
                now: current)
            payload = verifiedPayload
            verifiedClientID = cid
        }

        return try validatePayload(
            payload,
            exchangeProtocol: exchangeProtocol,
            origin: origin,
            host: host,
            verifiedClientID: verifiedClientID,
            credentials: credentials,
            now: current)
    }

    // MARK: - Present

    /// Signs each selected credential (KB-JWT with `aud: "origin:<origin>"` for SD-JWT VC, or
    /// ISO 18013-5 `DeviceResponse` with `OpenID4VPDCAPIHandover` for mdoc), encrypts the response
    /// as JWE (`dc_api.jwt`), and returns the UTF-8 JSON `{"response": "<JWE>"}`.
    func present(_ request: HAIPDCAPIPresentationRequest) throws -> Data {
        try checkStillValid(request)
        var vpToken: [String: [String]] = [:]
        for answer in request.answers {
            let presentation = try signPresentation(answer: answer, request: request)
            vpToken[answer.queryID] = [presentation]
        }
        try checkStillValid(request)

        var payload: [String: Any] = ["vp_token": vpToken]
        if let state = request.state {
            payload["state"] = state
        }
        let plaintext = try JSONSerialization.data(withJSONObject: payload)
        let jwe = try WalletJWE.encrypt(
            plaintext,
            to: request.encryptionKey,
            kid: request.encryptionKeyID,
            enc: request.enc)
        return try JSONSerialization.data(withJSONObject: ["response": jwe])
    }

    // MARK: - Verification Helpers

    private func extractCompactRequestJWT(from data: Data) throws -> String {
        if let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let jwt = object["request"] as? String {
            return jwt.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if let text = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
           text.split(separator: ".").count == 3 {
            return text
        }
        throw WalletError.invalidRequest("The signed DC API request is missing its request JWT.")
    }

    private func verifySignedHeaderAndSignature(
        parts: JWS.Parts,
        payload: [String: Any],
        host: String,
        roots: [Data],
        now: Date
    ) throws -> String {
        guard parts.header["alg"] as? String == "ES256" else {
            throw WalletError.untrustedVerifier("The presentation request must be signed with ES256.")
        }
        guard parts.header["typ"] as? String == "oauth-authz-req+jwt" else {
            throw WalletError.invalidRequest("The presentation request has an invalid or missing typ header.")
        }
        guard parts.header["crit"] == nil else {
            throw WalletError.invalidRequest("The presentation request uses an unsupported critical header.")
        }
        guard let encoded = parts.header["x5c"] as? [String], (1...8).contains(encoded.count) else {
            throw WalletError.untrustedVerifier("The presentation request has no certificate chain.")
        }
        let chain = encoded.compactMap { Data(base64Encoded: $0) }
        guard chain.count == encoded.count, let leaf = chain.first else {
            throw WalletError.untrustedVerifier("The presentation request certificate chain is malformed.")
        }
        let expectedClientID = HAIPPresentationLink.clientIDPrefix + Base64URL.encode(Data(SHA256.hash(data: leaf)))
        guard let clientID = payload["client_id"] as? String, clientID == expectedClientID else {
            throw WalletError.untrustedVerifier("The request client_id does not match its signing certificate.")
        }
        guard CertificateChainTrust.isTrusted(chain, roots: roots, now: now) else {
            throw WalletError.untrustedVerifier("The verifier certificate is not trusted.")
        }
        guard let hostURL = URL(string: "https://" + host),
              IssuerCertificateNames.matches(issuer: hostURL, in: leaf, dnsOnly: true)
        else {
            throw WalletError.untrustedVerifier("The verifier certificate does not match \(host).")
        }
        guard let certificate = SecCertificateCreateWithData(nil, leaf as CFData),
              let key = SecCertificateCopyKey(certificate),
              let point = SecKeyCopyExternalRepresentation(key, nil) as Data?,
              let jwk = PublicJWK(x963: point),
              let verifying = jwk.cryptoKey,
              JWS.verifyES256(parts, with: verifying)
        else {
            throw WalletError.untrustedVerifier("The presentation request signature is not valid.")
        }
        return clientID
    }

    /// Verifies a JWS JSON Serialization (`openid4vp-v1-multisigned`, RFC 7515 §7.2) request.
    /// Accepts the first signature whose `x5c` chains to a trusted root for `host`, matches
    /// `client_id` (if present in payload or protected header), and passes ES256 verification.
    private func verifyMultisignedRequest(
        from data: Data,
        host: String,
        roots: [Data],
        now: Date
    ) throws -> ([String: Any], String) {
        let jwsObject: [String: Any]
        if let outer = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            if let wrapped = outer["request"] as? [String: Any] {
                jwsObject = wrapped
            } else if let wrappedStr = outer["request"] as? String,
                      let wrappedData = wrappedStr.data(using: .utf8),
                      let parsed = try? JSONSerialization.jsonObject(with: wrappedData) as? [String: Any] {
                jwsObject = parsed
            } else {
                jwsObject = outer
            }
        } else {
            throw WalletError.invalidRequest("The multisigned DC API request is not valid JSON.")
        }

        guard let payloadB64 = jwsObject["payload"] as? String,
              let payloadData = Base64URL.decode(payloadB64),
              let payload = try? JSONSerialization.jsonObject(with: payloadData) as? [String: Any],
              let signatures = jwsObject["signatures"] as? [[String: Any]],
              !signatures.isEmpty
        else {
            throw WalletError.invalidRequest("The multisigned DC API request is malformed.")
        }

        var lastError: Error = WalletError.untrustedVerifier("No trusted signature found in the multisigned request.")
        for entry in signatures {
            guard let protectedB64 = entry["protected"] as? String,
                  let signatureB64 = entry["signature"] as? String,
                  let parts = JWS.parse("\(protectedB64).\(payloadB64).\(signatureB64)")
            else {
                lastError = WalletError.invalidRequest("A signature entry in the multisigned request is malformed.")
                continue
            }
            // In multisigned OpenID4VP, client_id may appear either in payload or per-signature header.
            var effectivePayload = payload
            if effectivePayload["client_id"] == nil,
               let headerClientID = (entry["header"] as? [String: Any])?["client_id"] as? String
                ?? parts.header["client_id"] as? String {
                effectivePayload["client_id"] = headerClientID
            }
            do {
                let cid = try verifySignedHeaderAndSignature(
                    parts: parts,
                    payload: effectivePayload,
                    host: host,
                    roots: roots,
                    now: now)
                return (payload, cid)
            } catch {
                lastError = error
            }
        }
        throw lastError
    }

    private func validatePayload(
        _ payload: [String: Any],
        exchangeProtocol: HAIPDCAPIProtocol,
        origin: String,
        host: String,
        verifiedClientID: String?,
        credentials: [StoredCredential],
        now: Date
    ) throws -> HAIPDCAPIPresentationRequest {
        for forbidden in Self.refusedCommonMembers where payload[forbidden] != nil {
            throw WalletError.invalidRequest("The request contains an unsupported or disallowed parameter (\(forbidden)).")
        }

        if let audience = payload["aud"] {
            guard (audience as? String) == HAIPPresentationRequestValidator.selfIssuedAudience
                || (audience as? [String]) == [HAIPPresentationRequestValidator.selfIssuedAudience]
            else {
                throw WalletError.invalidRequest("The request is addressed to another wallet.")
            }
        }

        if exchangeProtocol != .unsignedV1 {
            guard let expectedOrigins = payload["expected_origins"] as? [String],
                  !expectedOrigins.isEmpty,
                  expectedOrigins.contains(origin)
            else {
                throw WalletError.untrustedVerifier("The request expected_origins does not include \(origin).")
            }
        }

        guard payload["response_type"] as? String == "vp_token",
              payload["response_mode"] as? String == "dc_api.jwt"
        else {
            throw WalletError.invalidRequest("The request must use response_type=vp_token and response_mode=dc_api.jwt.")
        }

        guard let nonce = payload["nonce"] as? String, (8...256).contains(nonce.count) else {
            throw WalletError.invalidRequest("The request is missing a valid nonce.")
        }

        var state: String?
        if let rawState = payload["state"] {
            guard let text = rawState as? String, !text.isEmpty, text.count <= 512 else {
                throw WalletError.invalidRequest("The request state parameter is invalid.")
            }
            state = text
        }

        var expiresAt: Date?
        if let rawExp = payload["exp"] {
            guard let exp = Self.number(rawExp) else {
                throw WalletError.invalidRequest("The request exp claim is invalid.")
            }
            let date = Date(timeIntervalSince1970: exp)
            guard date > now else {
                throw WalletError.invalidRequest("The presentation request has expired.")
            }
            expiresAt = date
        }
        if let rawIat = payload["iat"] {
            guard let iat = Self.number(rawIat), iat <= now.timeIntervalSince1970 + Self.clockSkew else {
                throw WalletError.invalidRequest("The presentation request iat claim is invalid.")
            }
        }

        let (encKey, encKid, encAlg) = try HAIPPresentationRequestValidator.selectEncryptionKey(payload["client_metadata"])
        let vpFormats = (payload["client_metadata"] as? [String: Any])?["vp_formats_supported"] as? [String: Any]
        let answers = try HAIPPresentationRequestValidator.evaluateDCQL(
            payload["dcql_query"], credentials: credentials, vpFormats: vpFormats, now: now)

        return HAIPDCAPIPresentationRequest(
            exchangeProtocol: exchangeProtocol,
            origin: origin,
            verifierHost: host,
            clientID: verifiedClientID,
            nonce: nonce,
            state: state,
            expiresAt: expiresAt,
            encryptionKey: encKey,
            encryptionKeyID: encKid,
            enc: encAlg,
            answers: answers)
    }

    private func checkStillValid(_ request: HAIPDCAPIPresentationRequest) throws {
        let current = now()
        if let expiresAt = request.expiresAt, expiresAt <= current {
            throw WalletError.invalidRequest("The presentation request has expired.")
        }
        for answer in request.answers {
            if let expiry = answer.credential.expiresAt, expiry <= current {
                throw WalletError.noMatchingCredential
            }
        }
    }

    private func signPresentation(answer: HAIPPresentationAnswer, request: HAIPDCAPIPresentationRequest) throws -> String {
        if answer.credential.isMdoc {
            return try MdocPresentation.buildDCAPIDeviceResponse(
                credential: answer.credential,
                selectedTokens: answer.selection.disclosures,
                origin: request.origin,
                nonce: request.nonce,
                encryptionKey: request.encryptionKey,
                sign: { message in
                    try self.sign(
                        answer.credential.keyTag,
                        message,
                        String(localized: "Share your credential with \(request.verifierHost)"))
                })
        }
        // OpenID4VP 1.0 Appendix A.3: SD-JWT VC KB-JWT `aud` is `"origin:<origin>"` for DC API.
        return try HAIPPresentationClient.presentation(
            for: answer.credential,
            disclosures: answer.selection.disclosures,
            clientID: "origin:\(request.origin)",
            nonce: request.nonce,
            issuedAt: now(),
            sign: { message in
                try self.sign(
                    answer.credential.keyTag,
                    message,
                    String(localized: "Share your credential with \(request.verifierHost)"))
            })
    }

    private static func number(_ value: Any) -> Double? {
        guard let n = value as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID() else { return nil }
        let d = n.doubleValue
        return d.isFinite ? d : nil
    }
}
