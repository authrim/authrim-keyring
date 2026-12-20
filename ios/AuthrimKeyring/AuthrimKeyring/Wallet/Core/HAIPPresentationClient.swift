import CryptoKit
import Foundation
import Security

/// An `openid4vp://` (or `haip-vp://`) link for general OpenID4VP 1.0 + HAIP 1.0 presentation:
/// `x509_hash` client identifier and a signed request object fetched by reference (`get` or `post`).
nonisolated struct HAIPPresentationLink: Sendable, Equatable {
    enum RequestURIMethod: String, Sendable, Equatable {
        case get
        case post
    }

    static let schemes: Set<String> = ["openid4vp", "haip-vp"]
    static let clientIDPrefix = "x509_hash:"

    let clientID: String
    let requestURI: URL
    let method: RequestURIMethod

    init(_ text: String) throws {
        guard let components = URLComponents(string: text.trimmingCharacters(in: .whitespacesAndNewlines)),
              let scheme = components.scheme?.lowercased(), Self.schemes.contains(scheme)
        else { throw WalletError.notAPresentationRequest }

        let items = components.queryItems ?? []
        func value(_ name: String) -> String? {
            let found = items.filter { $0.name == name }
            return found.count == 1 ? found[0].value : nil
        }

        guard items.allSatisfy({ ["client_id", "request_uri", "request_uri_method"].contains($0.name) }),
              let clientID = value("client_id"), !clientID.isEmpty
        else { throw WalletError.invalidRequest("The presentation request link is incomplete.") }

        guard clientID.hasPrefix(Self.clientIDPrefix),
              Base64URL.decode(String(clientID.dropFirst(Self.clientIDPrefix.count)))?.count == 32
        else { throw WalletError.invalidRequest("Unsupported verifier client identifier prefix.") }

        guard let uri = value("request_uri"),
              let url = URL(string: uri),
              let checked = try? WalletHTTP.requireHTTPS(url, "The request URI"),
              checked.fragment == nil
        else { throw WalletError.invalidRequest("The presentation request URI is not valid.") }

        let methodRaw = (value("request_uri_method") ?? "get").lowercased()
        guard let method = RequestURIMethod(rawValue: methodRaw) else {
            throw WalletError.invalidRequest("Unsupported request_uri_method.")
        }

        self.clientID = clientID
        self.requestURI = checked
        self.method = method
    }
}

/// One matched credential query ready to be disclosed and signed with KB-JWT.
nonisolated struct HAIPPresentationAnswer: Sendable, Identifiable {
    let queryID: String
    var credential: StoredCredential
    var candidates: [StoredCredential]
    var selection: SDJWTDisclosureSelection
    /// Pre-computed selections per candidate credential ID so switching candidates updates disclosures.
    let selectionsByCredentialID: [UUID: SDJWTDisclosureSelection]

    var id: String { queryID }

    func answering(with chosen: StoredCredential) -> HAIPPresentationAnswer {
        guard candidates.contains(where: { $0.id == chosen.id }),
              let nextSelection = selectionsByCredentialID[chosen.id]
        else { return self }
        var copy = self
        copy.credential = chosen
        copy.selection = nextSelection
        return copy
    }
}

/// A validated general OpenID4VP 1.0 + HAIP 1.0 presentation request.
nonisolated struct HAIPPresentationRequest: Sendable, Identifiable {
    let id = UUID()
    let clientID: String
    let verifierHost: String
    let responseURI: URL
    let nonce: String
    let state: String?
    let expiresAt: Date?
    let encryptionKey: PublicJWK
    let encryptionKeyID: String?
    let enc: String
    var answers: [HAIPPresentationAnswer]

    func answering(queryID: String, with chosen: StoredCredential) -> HAIPPresentationRequest {
        var copy = self
        if let index = copy.answers.firstIndex(where: { $0.queryID == queryID }) {
            copy.answers[index] = copy.answers[index].answering(with: chosen)
        }
        return copy
    }
}

/// Answers general OpenID4VP 1.0 + HAIP 1.0 (`x509_hash` + `direct_post.jwt`) presentation requests
/// for SD-JWT VC credentials, including selective disclosure via DCQL, `request_uri_method=post`
/// with `wallet_nonce`, optional `credential_sets`, and multi-key `client_metadata.jwks` filtering.
nonisolated final class HAIPPresentationClient: Sendable {
    private let http: WalletHTTP
    private let roots: [Data]
    private let developerIssuers: DeveloperIssuerRegistry?
    private let now: @Sendable () -> Date
    private let sign: @Sendable (String, Data, String) throws -> Data
    private let makeWalletNonce: @Sendable () -> String

    init(
        roots: [Data] = [],
        developerIssuers: DeveloperIssuerRegistry? = nil,
        http: WalletHTTP = WalletHTTP(),
        now: @escaping @Sendable () -> Date = { Date() },
        sign: @escaping @Sendable (String, Data, String) throws -> Data = { tag, message, reason in
            try HolderKey.sign(tag: tag, message: message, reason: reason)
        },
        makeWalletNonce: @escaping @Sendable () -> String = { HAIPPresentationClient.randomNonce() }
    ) {
        self.roots = roots
        self.developerIssuers = developerIssuers
        self.http = http
        self.now = now
        self.sign = sign
        self.makeWalletNonce = makeWalletNonce
    }

    private func trustedRoots(for host: String) -> [Data] {
        roots + (developerIssuers?.roots(forVerifierHost: host) ?? [])
    }

    // MARK: - Preview & Validate

    @concurrent
    func preview(link text: String, credentials: [StoredCredential]) async throws -> HAIPPresentationRequest {
        let link = try HAIPPresentationLink(text)
        guard let host = link.requestURI.host?.lowercased(), !host.isEmpty else {
            throw WalletError.invalidRequest("The request URI has no host.")
        }
        let anchorRoots = trustedRoots(for: host)
        guard !anchorRoots.isEmpty else {
            throw WalletError.untrustedVerifier("No trusted certificate authority is configured for \(host).")
        }

        let sentWalletNonce: String? = link.method == .post ? makeWalletNonce() : nil
        let response = if let sentWalletNonce {
            try await http.send(
                link.requestURI,
                method: "POST",
                headers: [
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/oauth-authz-req+jwt",
                ],
                body: WalletHTTP.formBody([("wallet_nonce", sentWalletNonce)]),
                origin: link.requestURI)
        } else {
            try await http.send(
                link.requestURI,
                headers: ["Accept": "application/oauth-authz-req+jwt"],
                origin: link.requestURI)
        }

        guard response.status == 200,
              let jwt = String(data: response.data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
              let parts = JWS.parse(jwt)
        else {
            throw WalletError.invalidRequest("The presentation request could not be read (HTTP \(response.status)).")
        }

        try verifySignature(parts, link: link, host: host, roots: anchorRoots)
        return try HAIPPresentationRequestValidator.validate(
            payload: parts.payload,
            link: link,
            verifierHost: host,
            expectedWalletNonce: sentWalletNonce,
            credentials: credentials,
            now: now())
    }

    private func verifySignature(_ parts: JWS.Parts, link: HAIPPresentationLink, host: String, roots: [Data]) throws {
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
        let hash = Base64URL.encode(Data(SHA256.hash(data: leaf)))
        guard link.clientID == HAIPPresentationLink.clientIDPrefix + hash else {
            throw WalletError.untrustedVerifier("The request client_id does not match its signing certificate.")
        }
        guard CertificateChainTrust.isTrusted(chain, roots: roots, now: now()) else {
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
    }

    // MARK: - Present

    /// Signs each selected credential with a fresh KB-JWT, encrypts the response as JWE, and posts it
    /// to `response_uri`. Returns an optional same-host HTTPS `redirect_uri` if the verifier provides one.
    func present(_ request: HAIPPresentationRequest) async throws -> URL? {
        try checkStillValid(request)
        var vpToken: [String: [String]] = [:]
        for answer in request.answers {
            let presentation = try await signPresentation(answer: answer, request: request)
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
        let response = try await http.send(
            request.responseURI,
            method: "POST",
            headers: [
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            ],
            body: WalletHTTP.formBody([("response", jwe)]),
            origin: request.responseURI)
        guard response.isSuccess else {
            let object = (try? JSONSerialization.jsonObject(with: response.data)) as? [String: Any]
            throw WalletError.presentationRefused(
                (object?["error_description"] as? String) ?? response.errorCode ?? "HTTP \(response.status)")
        }
        if let object = (try? JSONSerialization.jsonObject(with: response.data)) as? [String: Any],
           let text = object["redirect_uri"] as? String,
           let url = URL(string: text),
           let checked = try? WalletHTTP.requireHTTPS(url, "The return address"),
           checked.host?.lowercased() == request.verifierHost {
            return checked
        }
        return nil
    }

    private func checkStillValid(_ request: HAIPPresentationRequest) throws {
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

    @concurrent
    private func signPresentation(answer: HAIPPresentationAnswer, request: HAIPPresentationRequest) async throws -> String {
        if answer.credential.isMdoc {
            return try MdocPresentation.buildDeviceResponse(
                credential: answer.credential,
                selectedTokens: answer.selection.disclosures,
                clientID: request.clientID,
                nonce: request.nonce,
                encryptionKey: request.encryptionKey,
                responseURI: request.responseURI,
                sign: { message in
                    try self.sign(
                        answer.credential.keyTag,
                        message,
                        String(localized: "Share your credential with \(request.verifierHost)"))
                })
        }
        return try Self.presentation(
            for: answer.credential,
            disclosures: answer.selection.disclosures,
            clientID: request.clientID,
            nonce: request.nonce,
            issuedAt: now(),
            sign: { message in
                try self.sign(
                    answer.credential.keyTag,
                    message,
                    String(localized: "Share your credential with \(request.verifierHost)"))
            })
    }

    /// `<issuer JWT>~<d1>~...~<KB-JWT>` bound to `clientID`, `nonce`, and the disclosed presentation's `sd_hash`.
    static func presentation(
        for credential: StoredCredential,
        disclosures: [String],
        clientID: String,
        nonce: String,
        issuedAt: Date,
        sign: (Data) throws -> Data
    ) throws -> String {
        let parsed = try ParsedSDJWT(credential.sdJwt)
        let prefix = ([parsed.issuerJWT] + disclosures).joined(separator: "~") + "~"
        let payload: [String: Any] = [
            "iat": Int(issuedAt.timeIntervalSince1970),
            "aud": clientID,
            "nonce": nonce,
            "sd_hash": OpenID4VPClient.sha256(prefix),
        ]
        let kbJWT = try JWS.make(header: ["alg": "ES256", "typ": "kb+jwt"], payload: payload, sign: sign)
        return prefix + kbJWT
    }

    static func randomNonce() -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        return Base64URL.encode(Data(bytes))
    }
}

// MARK: - Request Validator

nonisolated enum HAIPPresentationRequestValidator {
    static let selfIssuedAudience = "https://self-issued.me/v2"
    static let clockSkew: TimeInterval = 60

    private static let refusedMembers: Set<String> = [
        "redirect_uri",
        "expected_origins",
        "transaction_data",
        "presentation_definition",
        "presentation_definition_uri",
        "scope",
        "request_uri",
    ]

    static func validate(
        payload: [String: Any],
        link: HAIPPresentationLink,
        verifierHost: String,
        expectedWalletNonce: String?,
        credentials: [StoredCredential],
        now: Date
    ) throws -> HAIPPresentationRequest {
        for forbidden in refusedMembers where payload[forbidden] != nil {
            throw WalletError.invalidRequest("The request contains an unsupported or disallowed parameter (\(forbidden)).")
        }

        if let audience = payload["aud"] {
            guard (audience as? String) == selfIssuedAudience
                || (audience as? [String]) == [selfIssuedAudience]
            else {
                throw WalletError.invalidRequest("The request is addressed to another wallet.")
            }
        }

        guard payload["client_id"] as? String == link.clientID else {
            throw WalletError.untrustedVerifier("The request client_id does not match the link.")
        }

        if let expectedWalletNonce {
            guard payload["wallet_nonce"] as? String == expectedWalletNonce else {
                throw WalletError.invalidRequest("The request wallet_nonce does not match.")
            }
        }

        guard payload["response_type"] as? String == "vp_token",
              payload["response_mode"] as? String == "direct_post.jwt",
              let responseText = payload["response_uri"] as? String,
              let responseURL = URL(string: responseText),
              let responseURI = try? WalletHTTP.requireHTTPS(responseURL, "The response URI"),
              responseURI.fragment == nil,
              responseURI.host?.lowercased() == verifierHost
        else {
            throw WalletError.untrustedVerifier("The request must use direct_post.jwt to its own verifier.")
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
            guard let exp = number(rawExp) else {
                throw WalletError.invalidRequest("The request exp claim is invalid.")
            }
            let date = Date(timeIntervalSince1970: exp)
            guard date > now else {
                throw WalletError.invalidRequest("The presentation request has expired.")
            }
            expiresAt = date
        }
        if let rawIat = payload["iat"] {
            guard let iat = number(rawIat), iat <= now.timeIntervalSince1970 + clockSkew else {
                throw WalletError.invalidRequest("The presentation request iat claim is invalid.")
            }
        }

        let (encKey, encKid, encAlg) = try selectEncryptionKey(payload["client_metadata"])
        let vpFormats = (payload["client_metadata"] as? [String: Any])?["vp_formats_supported"] as? [String: Any]
        let answers = try evaluateDCQL(
            payload["dcql_query"], credentials: credentials, vpFormats: vpFormats, now: now)

        return HAIPPresentationRequest(
            clientID: link.clientID,
            verifierHost: verifierHost,
            responseURI: responseURI,
            nonce: nonce,
            state: state,
            expiresAt: expiresAt,
            encryptionKey: encKey,
            encryptionKeyID: encKid,
            enc: encAlg,
            answers: answers)
    }

    /// Selects the first usable P-256 ECDH-ES encryption key from `client_metadata.jwks.keys`,
    /// ignoring any unusable keys (e.g. wrong curve, RSA, signing-only, or unsupported alg).
    static func selectEncryptionKey(_ value: Any?) throws -> (PublicJWK, String?, String) {
        guard let metadata = value as? [String: Any],
              let keys = (metadata["jwks"] as? [String: Any])?["keys"] as? [[String: Any]],
              !keys.isEmpty
        else {
            throw WalletError.invalidRequest("The request has no response encryption keys.")
        }

        let offered: [String]
        if let list = metadata["encrypted_response_enc_values_supported"] as? [String], !list.isEmpty {
            offered = list
        } else {
            // OpenID4VP 1.0 default content encryption algorithm when omitted.
            offered = ["A128GCM"]
        }
        guard let enc = WalletJWE.supportedContentEncryption.first(where: offered.contains) else {
            throw WalletError.invalidRequest("The request offers no supported content encryption algorithm.")
        }

        for candidate in keys {
            guard candidate["d"] == nil,
                  candidate["kty"] as? String == "EC",
                  candidate["crv"] as? String == "P-256",
                  (candidate["use"] as? String).map({ $0 == "enc" }) ?? true,
                  (candidate["alg"] as? String).map({ $0 == "ECDH-ES" }) ?? true,
                  let jwk = PublicJWK(from: candidate),
                  jwk.cryptoKey != nil
            else { continue }
            let kid = (candidate["kid"] as? String).flatMap { !$0.isEmpty && $0.count <= 512 ? $0 : nil }
            return (jwk, kid, enc)
        }
        throw WalletError.invalidRequest("The request has no usable P-256 ECDH-ES response encryption key.")
    }

    private static func verifierSupportsFormat(_ format: String, in vpFormats: [String: Any]?) -> Bool {
        guard let vpFormats else { return true }
        if format == "dc+sd-jwt" {
            guard let sdJwtFormat = vpFormats["dc+sd-jwt"] as? [String: Any] else { return false }
            if let sdAlgs = sdJwtFormat["sd-jwt_alg_values"] as? [String], !sdAlgs.contains("ES256") {
                return false
            }
            if let kbAlgs = sdJwtFormat["kb-jwt_alg_values"] as? [String], !kbAlgs.contains("ES256") {
                return false
            }
            return true
        }
        if format == MdocVerifier.formatIdentifier {
            guard let mdocFormat = vpFormats[MdocVerifier.formatIdentifier] as? [String: Any] else { return false }
            func supportsES256(_ raw: Any?) -> Bool {
                guard let raw else { return true }
                guard let list = raw as? [Any], !list.isEmpty else { return false }
                return list.contains { item in
                    if let n = item as? NSNumber,
                       CFGetTypeID(n) != CFBooleanGetTypeID(),
                       !CFNumberIsFloatType(n as CFNumber) {
                        return n.int64Value == -7
                    }
                    if let s = item as? String { return s == "ES256" }
                    return false
                }
            }
            return supportsES256(mdocFormat["issuerauth_alg_values"])
                && supportsES256(mdocFormat["deviceauth_alg_values"])
        }
        return false
    }

    // MARK: - DCQL Evaluation

    private struct CredentialQuery {
        let id: String
        let format: String
        let vcts: [String]
        let authorityKeyIDs: [Data]
        let claims: [DCQLClaimQuery]?
        let claimSets: [[String]]?
    }

    private struct CredentialSet {
        let options: [[String]]
        let required: Bool
    }

    private static func evaluateDCQL(
        _ value: Any?,
        credentials: [StoredCredential],
        vpFormats: [String: Any]?,
        now: Date
    ) throws -> [HAIPPresentationAnswer] {
        let invalid = WalletError.invalidRequest("The presentation request has an invalid DCQL query.")
        guard let query = value as? [String: Any],
              let rawCredentials = query["credentials"] as? [[String: Any]],
              !rawCredentials.isEmpty
        else { throw invalid }

        var parsedQueries: [CredentialQuery] = []
        var byID: [String: CredentialQuery] = [:]
        for raw in rawCredentials {
            let parsed = try parseCredentialQuery(raw)
            guard byID[parsed.id] == nil else { throw invalid }
            byID[parsed.id] = parsed
            parsedQueries.append(parsed)
        }

        // Compute matches per credential query ID (filtering out queries whose format algorithms the verifier does not support).
        // Reuse decoded mdoc data across queries so portrait-heavy mdocs are decoded at most once per evaluation.
        var mdocCache: [UUID: MdocPresentation.PreparedMdoc?] = [:]
        var answersByID: [String: HAIPPresentationAnswer] = [:]
        for cq in parsedQueries where verifierSupportsFormat(cq.format, in: vpFormats) {
            if let answer = matchQuery(cq, against: credentials, now: now, mdocCache: &mdocCache) {
                answersByID[cq.id] = answer
            }
        }

        if let rawSets = query["credential_sets"] {
            guard let setList = rawSets as? [[String: Any]], !setList.isEmpty else { throw invalid }
            var selectedIDs: [String] = []
            var seen = Set<String>()
            for rawSet in setList {
                guard let options = rawSet["options"] as? [[String]], !options.isEmpty else { throw invalid }
                let required = (rawSet["required"] as? Bool) ?? true
                if let matchedOption = options.first(where: { option in
                    !option.isEmpty && option.allSatisfy { answersByID[$0] != nil }
                }) {
                    for id in matchedOption where seen.insert(id).inserted {
                        selectedIDs.append(id)
                    }
                } else if required {
                    throw WalletError.noMatchingCredential
                }
            }
            guard !selectedIDs.isEmpty else { throw WalletError.noMatchingCredential }
            return selectedIDs.compactMap { answersByID[$0] }
        } else {
            var answers: [HAIPPresentationAnswer] = []
            for cq in parsedQueries {
                guard let answer = answersByID[cq.id] else {
                    throw WalletError.noMatchingCredential
                }
                answers.append(answer)
            }
            return answers
        }
    }

    private static func parseCredentialQuery(_ raw: [String: Any]) throws -> CredentialQuery {
        let invalid = WalletError.invalidRequest("The presentation request has an unsupported DCQL credential query.")
        guard let id = raw["id"] as? String, !id.isEmpty, id.count <= 64,
              let format = raw["format"] as? String, !format.isEmpty
        else { throw invalid }

        let vcts: [String]
        if let meta = raw["meta"] as? [String: Any] {
            if format == MdocVerifier.formatIdentifier {
                guard let doctype = meta["doctype_value"] as? String, !doctype.isEmpty else {
                    throw invalid
                }
                vcts = [doctype]
            } else if format == "dc+sd-jwt" {
                if let list = meta["vct_values"] as? [String], !list.isEmpty {
                    vcts = list
                } else {
                    vcts = []
                }
            } else {
                vcts = []
            }
        } else if format == MdocVerifier.formatIdentifier {
            throw invalid
        } else {
            vcts = []
        }

        var claims: [DCQLClaimQuery]?
        if let rawClaims = raw["claims"] {
            guard let list = rawClaims as? [[String: Any]], !list.isEmpty else { throw invalid }
            var parsed: [DCQLClaimQuery] = []
            var seenClaimIDs = Set<String>()
            for item in list {
                guard let rawPath = item["path"] as? [Any],
                      let path = DCQLClaimPathComponent.parse(rawPath)
                else { throw invalid }
                let claimID = item["id"] as? String
                if let claimID {
                    guard seenClaimIDs.insert(claimID).inserted else { throw invalid }
                }
                var allowedValues: [String]?
                if let rawValues = item["values"] {
                    guard let values = rawValues as? [Any], !values.isEmpty else { throw invalid }
                    let encoded: [String] = try values.map { value in
                        let isSupportedScalar: Bool
                        if value is String {
                            isSupportedScalar = true
                        } else if let num = value as? NSNumber {
                            isSupportedScalar =
                                CFGetTypeID(num) == CFBooleanGetTypeID()
                                || !CFNumberIsFloatType(num as CFNumber)
                        } else {
                            isSupportedScalar = false
                        }
                        guard isSupportedScalar,
                              let canonical = SDJWTSelectiveDisclosure.canonicalScalarJSON(value)
                        else { throw invalid }
                        return canonical
                    }
                    allowedValues = encoded
                }
                let intentToRetain: Bool?
                if let rawRetain = item["intent_to_retain"] {
                    guard let num = rawRetain as? NSNumber,
                          CFGetTypeID(num) == CFBooleanGetTypeID()
                    else { throw invalid }
                    intentToRetain = num.boolValue
                } else {
                    intentToRetain = nil
                }
                parsed.append(DCQLClaimQuery(
                    id: claimID,
                    path: path,
                    allowedValuesJSON: allowedValues,
                    intentToRetain: intentToRetain))
            }
            claims = parsed
        }

        var claimSets: [[String]]?
        if let rawClaimSets = raw["claim_sets"] {
            guard let claims, !claims.isEmpty,
                  let sets = rawClaimSets as? [[String]], !sets.isEmpty,
                  claims.allSatisfy({ $0.id != nil && !($0.id?.isEmpty ?? true) })
            else { throw invalid }
            let definedClaimIDs = Set(claims.compactMap(\.id))
            guard sets.allSatisfy({ set in
                !set.isEmpty
                    && Set(set).count == set.count
                    && set.allSatisfy { definedClaimIDs.contains($0) }
            }) else { throw invalid }
            claimSets = sets
        }

        var akis: [Data] = []
        if let rawAuthorities = raw["trusted_authorities"] {
            guard let list = rawAuthorities as? [[String: Any]], !list.isEmpty else { throw invalid }
            for entry in list where entry["type"] as? String == "aki" {
                if let values = entry["values"] as? [String] {
                    akis.append(contentsOf: values.compactMap(Base64URL.decode))
                }
            }
        }

        return CredentialQuery(
            id: id, format: format, vcts: vcts, authorityKeyIDs: akis,
            claims: claims, claimSets: claimSets)
    }

    private static func matchQuery(
        _ query: CredentialQuery,
        against credentials: [StoredCredential],
        now: Date,
        mdocCache: inout [UUID: MdocPresentation.PreparedMdoc?]
    ) -> HAIPPresentationAnswer? {
        let isMdocQuery = query.format == MdocVerifier.formatIdentifier
        guard (query.format == "dc+sd-jwt" || isMdocQuery), !query.vcts.isEmpty else { return nil }
        var matched: [StoredCredential] = []
        var selections: [UUID: SDJWTDisclosureSelection] = [:]

        for credential in credentials {
            guard credential.isMdoc == isMdocQuery else { continue }
            if isMdocQuery {
                guard query.vcts.contains(where: { $0.utf8.elementsEqual(credential.vct.utf8) }) else { continue }
            } else {
                guard query.vcts.contains(credential.vct) else { continue }
            }
            if let expiry = credential.expiresAt, expiry <= now { continue }
            guard !credential.isBlockedByIssuer else { continue }
            let preparedMdoc: MdocPresentation.PreparedMdoc?
            if isMdocQuery {
                if let cached = mdocCache[credential.id] {
                    preparedMdoc = cached
                } else {
                    let parsed = MdocPresentation.prepare(from: credential.sdJwt)
                    mdocCache[credential.id] = parsed
                    preparedMdoc = parsed
                }
                guard preparedMdoc != nil else { continue }
            } else {
                preparedMdoc = nil
            }
            if !query.authorityKeyIDs.isEmpty {
                if let preparedMdoc {
                    let matchesAKI = preparedMdoc.certificateChainDER.contains { certDER in
                        guard let aki = CertificateKeyIdentifiers.authorityKeyIdentifier(of: certDER) else {
                            return false
                        }
                        return query.authorityKeyIDs.contains(aki)
                    }
                    guard matchesAKI else { continue }
                } else if !HAIPLoginRequestValidator.carriesAuthority(credential, anyOf: query.authorityKeyIDs) {
                    continue
                }
            }
            let selection: SDJWTDisclosureSelection?
            if let preparedMdoc {
                selection = MdocPresentation.select(
                    from: preparedMdoc, claims: query.claims, claimSets: query.claimSets)
            } else {
                selection = SDJWTSelectiveDisclosure.select(
                    from: credential.sdJwt, claims: query.claims, claimSets: query.claimSets)
            }
            guard let selection else { continue }
            matched.append(credential)
            selections[credential.id] = selection
        }

        guard let first = matched.first, let firstSelection = selections[first.id] else { return nil }
        return HAIPPresentationAnswer(
            queryID: query.id,
            credential: first,
            candidates: matched,
            selection: firstSelection,
            selectionsByCredentialID: selections)
    }

    private static func number(_ value: Any) -> Double? {
        if let num = value as? NSNumber, CFGetTypeID(num) != CFBooleanGetTypeID() {
            return num.doubleValue
        }
        return nil
    }
}
