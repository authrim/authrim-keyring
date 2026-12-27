import Foundation

/// A credential configuration the wallet can use: SD-JWT VC (`dc+sd-jwt`) or ISO 18013-5 (`mso_mdoc`).
nonisolated struct VerifiedConfiguration: Sendable, Equatable {
    let id: String
    let scope: String?
    let vct: String
    let name: String
    let claimNames: [String]
    let claimNameDirections: [CredentialTextDirection]
    let claimDisplaySources: [CredentialClaimDisplaySource]
    let displaySource: CredentialDisplaySource?
    let keyAttestationRequirements: KeyAttestationRequirements?
    var format: String = "dc+sd-jwt"
}

/// Issuer and authorization server metadata after the checks of OpenID4VCI 1.0 section 12 and RFC 8414.
nonisolated struct VerifiedIssuer: Sendable {
    let issuer: URL
    let authorizationServer: URL
    let displayName: String?
    let displayDirection: CredentialTextDirection?
    let issuerLogo: CredentialDisplaySource.ImageReference?
    let credentialEndpoint: URL
    let deferredCredentialEndpoint: URL?
    let notificationEndpoint: URL?
    let nonceEndpoint: URL?
    let tokenEndpoint: URL
    let authorizationEndpoint: URL?
    let pushedAuthorizationRequestEndpoint: URL?
    let challengeEndpoint: URL?
    let supportsAuthorizationDetails: Bool
    let advertisesAuthorizationServers: Bool
    /// AS metadata advertises an ES256 DPoP proof algorithm (RFC 9449).
    let supportsDPoP: Bool
    /// AS metadata offers attestation-based client authentication at the Token Endpoint.
    let supportsWalletAttestation: Bool
    let configuration: VerifiedConfiguration
    let additionalConfigurations: [VerifiedConfiguration]

    var configurations: [VerifiedConfiguration] { [configuration] + additionalConfigurations }

    func filteringConfigurations(_ keep: (VerifiedConfiguration) -> Bool) -> VerifiedIssuer? {
        let kept = configurations.filter(keep)
        guard let first = kept.first else { return nil }
        return VerifiedIssuer(
            issuer: issuer, authorizationServer: authorizationServer,
            displayName: displayName, displayDirection: displayDirection, issuerLogo: issuerLogo,
            credentialEndpoint: credentialEndpoint, deferredCredentialEndpoint: deferredCredentialEndpoint,
            notificationEndpoint: notificationEndpoint, nonceEndpoint: nonceEndpoint,
            tokenEndpoint: tokenEndpoint, authorizationEndpoint: authorizationEndpoint,
            pushedAuthorizationRequestEndpoint: pushedAuthorizationRequestEndpoint,
            challengeEndpoint: challengeEndpoint, supportsAuthorizationDetails: supportsAuthorizationDetails,
            advertisesAuthorizationServers: advertisesAuthorizationServers,
            supportsDPoP: supportsDPoP, supportsWalletAttestation: supportsWalletAttestation,
            configuration: first, additionalConfigurations: Array(kept.dropFirst()))
    }
}

nonisolated enum IssuerMetadata {
    /// Inserts `/.well-known/<suffix>` between host and path (RFC 8615, OpenID4VCI 12.2.2, RFC 8414 3.1).
    static func wellKnownURL(for identifier: URL, suffix: String) -> URL? {
        guard var components = URLComponents(url: identifier, resolvingAgainstBaseURL: false) else { return nil }
        // Keep the identifier's encoding: `%3A` and `:` need not name the same resource (RFC 3986 2.2).
        var path = components.percentEncodedPath
        if path == "/" { path = "" }
        // RFC 8414 §3.1: omit trailing slash from the path component when building the OAuth AS
        // metadata URL (e.g. `https://host/test/a/alias/` -> `/.well-known/oauth-authorization-server/test/a/alias`).
        if suffix == "oauth-authorization-server", path.hasSuffix("/") {
            path.removeLast()
        }
        components.percentEncodedPath = "/.well-known/\(suffix)" + path
        components.query = nil
        components.fragment = nil
        return components.url
    }

    /// The issuer identifier must be an https URL without query, fragment or user info, and its path
    /// must already be normalized (no empty, `.` or `..` segments, encoded or not), so the well-known
    /// URL built from it names the same path the identifier does.
    static func issuerURL(_ text: String) throws -> URL {
        guard let url = URL(string: text), let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.query == nil, components.fragment == nil,
              (try? WalletHTTP.requireHTTPS(url, "The issuer")) != nil,
              isNormalizedPath(components.percentEncodedPath)
        else { throw WalletError.invalidIssuer("The credential issuer is not a valid https identifier.") }
        return url
    }

    private static func isNormalizedPath(_ path: String) -> Bool {
        if path.isEmpty || path == "/" { return true }
        guard path.hasPrefix("/") else { return false }
        // Allow a single trailing slash on a non-root path (e.g. OIDF Conformance Suite
        // `https://www.certification.openid.net/test/a/<alias>/`), while still rejecting `//`,
        // `.`, `..`, and percent-encoded slashes.
        let trimmed = path.hasSuffix("/") ? String(path.dropLast()) : path
        guard !trimmed.isEmpty, !trimmed.hasSuffix("/") else { return false }
        return trimmed.dropFirst().split(separator: "/", omittingEmptySubsequences: false).allSatisfy { segment in
            let decoded = segment.removingPercentEncoding ?? String(segment)
            return !decoded.isEmpty && decoded != "." && decoded != ".." && !decoded.contains("/")
        }
    }

    /// Fetches and validates everything the wallet needs for the offer. `preferredLanguages` orders display names.
    static func resolve(
        offer: ParsedOffer, http: WalletHTTP, preferredLanguages: [String],
        supportsKeyAttestation: Bool = false,
        canAuthenticateWithWalletAttestation: Bool = false,
        isHAIPOffer: Bool = false,
        isMdocTrusted: ((URL, String) -> Bool)? = nil
    ) async throws -> VerifiedIssuer {
        let issuer = try issuerURL(offer.credentialIssuer)
        guard let metadataURL = wellKnownURL(for: issuer, suffix: "openid-credential-issuer") else {
            throw WalletError.invalidIssuer("The issuer metadata URL cannot be built.")
        }
        let metadata = try await http.getJSON(
            metadataURL, origin: issuer, maxBytes: WalletHTTP.issuerMetadataLimit)
        guard (metadata["credential_issuer"] as? String) == offer.credentialIssuer else {
            throw WalletError.invalidIssuer("The issuer metadata names a different credential issuer.")
        }
        try requireSupportedEncryption(in: metadata)

        // An offer may select one of several advertised authorization servers. Without a hint,
        // only a single advertised server is unambiguous.
        let advertisesAuthorizationServers = metadata["authorization_servers"] != nil
        let servers: [String]
        if let advertised = metadata["authorization_servers"] {
            guard let listed = advertised as? [String] else {
                throw WalletError.invalidIssuer("The authorization server list is malformed.")
            }
            servers = listed
        } else {
            servers = [offer.credentialIssuer]
        }
        let serverIdentifier: String
        if let named = offer.authorizationServer {
            guard servers.contains(named) else {
                throw WalletError.invalidIssuer("The offer names an authorization server the issuer does not list.")
            }
            serverIdentifier = named
        } else {
            guard servers.count == 1, let only = servers.first else {
                throw WalletError.invalidIssuer("The offer must select one of the issuer's authorization servers.")
            }
            serverIdentifier = only
        }
        let server = try issuerURL(serverIdentifier)
        guard let serverMetadataURL = wellKnownURL(for: server, suffix: "oauth-authorization-server") else {
            throw WalletError.invalidIssuer("The authorization server metadata URL cannot be built.")
        }
        let serverMetadata = try await http.getJSON(serverMetadataURL)
        guard (serverMetadata["issuer"] as? String) == serverIdentifier else {
            throw WalletError.invalidIssuer("The authorization server metadata names a different issuer.")
        }
        // RFC 8414 defaults an omitted grant list to authorization_code and implicit.
        let grants: [String]
        if let advertised = serverMetadata["grant_types_supported"] {
            guard let listed = advertised as? [String] else {
                throw WalletError.invalidIssuer("The authorization server grant list is malformed.")
            }
            grants = listed
        } else {
            grants = ["authorization_code", "implicit"]
        }
        let isAuthorizationCode: Bool
        switch offer.grant {
        case .preAuthorized: isAuthorizationCode = false
        case .authorizationCode: isAuthorizationCode = true
        }
        guard grants.contains(isAuthorizationCode ? "authorization_code" : CredentialOfferParser.preAuthorizedGrant) else {
            throw WalletError.invalidIssuer(isAuthorizationCode
                ? "The authorization server does not support the authorization code grant."
                : "The authorization server does not support the pre-authorized code grant.")
        }
        let supportsDPoP = (serverMetadata["dpop_signing_alg_values_supported"] as? [String])?.contains("ES256") == true
        if isHAIPOffer && !supportsDPoP {
            throw WalletError.invalidIssuer("The HAIP authorization server does not support DPoP.")
        }
        let supportsWalletAttestation = (serverMetadata["token_endpoint_auth_methods_supported"] as? [String])?
            .contains("attest_jwt_client_auth") == true
        let supportsAuthorizationDetails = (serverMetadata["authorization_details_types_supported"] as? [String])?
            .contains("openid_credential") == true
        var authorizationEndpoint: URL?
        var pushedAuthorizationRequestEndpoint: URL?
        if isAuthorizationCode {
            let issuerResponseFlag = serverMetadata["authorization_response_iss_parameter_supported"] as? NSNumber
            guard (serverMetadata["response_types_supported"] as? [String])?.contains("code") == true,
                  (serverMetadata["code_challenge_methods_supported"] as? [String])?.contains("S256") == true,
                  issuerResponseFlag.map({ CFGetTypeID($0) == CFBooleanGetTypeID() && $0.boolValue }) == true,
                  supportsDPoP, supportsWalletAttestation, canAuthenticateWithWalletAttestation
            else { throw WalletError.invalidIssuer("The authorization server lacks the required authorization code security features.") }
            let authorization = try advertisedEndpoint(serverMetadata["authorization_endpoint"], "authorization_endpoint")
            let pushed = try advertisedEndpoint(
                serverMetadata["pushed_authorization_request_endpoint"], "pushed_authorization_request_endpoint")
            guard WalletHTTP.sameOrigin(authorization, server), WalletHTTP.sameOrigin(pushed, server) else {
                throw WalletError.invalidIssuer("The authorization endpoints are not on the authorization server's origin.")
            }
            authorizationEndpoint = authorization
            pushedAuthorizationRequestEndpoint = pushed
        } else {
            // OID4VCI 12.3 defaults this flag to false. Without anonymous access, this
            // wallet needs a usable WIA/DPoP path before it can send the one-time code.
            let allowsAnonymousTokenRequest: Bool
            if let advertised = serverMetadata["pre-authorized_grant_anonymous_access_supported"] {
                guard let flag = advertised as? NSNumber,
                      CFGetTypeID(flag) == CFBooleanGetTypeID() else {
                    throw WalletError.invalidIssuer("The anonymous pre-authorized grant policy is malformed.")
                }
                allowsAnonymousTokenRequest = flag.boolValue
            } else {
                allowsAnonymousTokenRequest = false
            }
            guard allowsAnonymousTokenRequest ||
                  (supportsWalletAttestation && supportsDPoP && canAuthenticateWithWalletAttestation) else {
                throw WalletError.invalidIssuer("The authorization server requires client authentication this wallet cannot provide.")
            }
        }

        // The issuer and its authorization server may delegate endpoints to other HTTPS hosts.
        // Each endpoint must come from the metadata fetched and identity-checked above.
        let credentialEndpoint = try advertisedEndpoint(metadata["credential_endpoint"], "credential_endpoint")
        let tokenEndpoint = try advertisedEndpoint(serverMetadata["token_endpoint"], "token_endpoint")
        // The token request carries the one-time code. Keep it on the authorization server's
        // origin even if metadata advertises a different host (a conservative subset of RFC 8414).
        guard WalletHTTP.sameOrigin(tokenEndpoint, server) else {
            throw WalletError.invalidIssuer("The token endpoint is not on the authorization server's origin.")
        }
        var deferredCredentialEndpoint: URL?
        if metadata["deferred_credential_endpoint"] != nil {
            let endpoint = try advertisedEndpoint(metadata["deferred_credential_endpoint"], "deferred_credential_endpoint")
            guard WalletHTTP.sameOrigin(endpoint, credentialEndpoint) else {
                throw WalletError.invalidIssuer("The deferred credential endpoint is not on the credential endpoint's origin.")
            }
            deferredCredentialEndpoint = endpoint
        }
        var notificationEndpoint: URL?
        if metadata["notification_endpoint"] != nil {
            let endpoint = try advertisedEndpoint(metadata["notification_endpoint"], "notification_endpoint")
            guard WalletHTTP.sameOrigin(endpoint, credentialEndpoint) else {
                throw WalletError.invalidIssuer("The notification endpoint is not on the credential endpoint's origin.")
            }
            notificationEndpoint = endpoint
        }
        var nonceEndpoint: URL?
        if metadata["nonce_endpoint"] != nil {
            nonceEndpoint = try advertisedEndpoint(metadata["nonce_endpoint"], "nonce_endpoint")
        }
        var challengeEndpoint: URL?
        if serverMetadata["challenge_endpoint"] != nil {
            let endpoint = try advertisedEndpoint(serverMetadata["challenge_endpoint"], "challenge_endpoint")
            guard WalletHTTP.sameOrigin(endpoint, server) else {
                throw WalletError.invalidIssuer("The challenge endpoint is not on the authorization server's origin.")
            }
            challengeEndpoint = endpoint
        }

        let configurations = metadata["credential_configurations_supported"] as? [String: Any] ?? [:]
        var supported: [VerifiedConfiguration] = []
        var requiresUnsupportedKeyAttestation = false
        var skippedUntrustedMdoc = false
        for id in offer.configurationIds {
            guard let raw = configurations[id] as? [String: Any] else { continue }
            let proofTypes = raw["proof_types_supported"] as? [String: Any]
            let jwtProof = proofTypes?["jwt"] as? [String: Any]
            let attestationValue = jwtProof?["key_attestations_required"]
            if attestationValue != nil && !supportsKeyAttestation {
                requiresUnsupportedKeyAttestation = true
                continue
            }
            let requirements = try attestationValue.map(parseKeyAttestationRequirements)
            if let configuration = configuration(
                id: id, raw: raw, languages: preferredLanguages, keyAttestationRequirements: requirements)
            {
                if !isHAIPOffer,
                   configuration.format == MdocVerifier.formatIdentifier,
                   let isMdocTrusted,
                   !isMdocTrusted(issuer, configuration.vct) {
                    skippedUntrustedMdoc = true
                    continue
                }
                supported.append(configuration)
            }
        }
        // The offer is presented as one set. Do not silently omit a type that needs an
        // unsupported holder proof and then redeem the code for only the other types.
        if requiresUnsupportedKeyAttestation { throw WalletError.unsupportedKeyAttestation }
        guard let configuration = supported.first else {
            if skippedUntrustedMdoc {
                throw WalletError.unsupportedIssuerCertificateTrust
            }
            // The issuer does not list any of them (a tenant lists a credential only when it enabled it).
            if !offer.configurationIds.contains(where: { configurations[$0] != nil }) {
                throw WalletError.credentialNotOffered
            }
            throw WalletError.invalidIssuer("The offered credential is not one this wallet supports.")
        }
        if isAuthorizationCode {
            if isHAIPOffer {
                guard supported.allSatisfy({ $0.scope != nil }) else {
                    throw WalletError.invalidIssuer("Each HAIP credential needs an OAuth scope.")
                }
            } else if !supported.allSatisfy({ $0.scope != nil }) && !supportsAuthorizationDetails {
                throw WalletError.invalidIssuer("The offered credentials need OAuth scopes or authorization details support.")
            }
        }
        let issuerDisplay = CredentialDisplayMetadata.issuerSource(
            metadata["display"], languages: preferredLanguages)
        return VerifiedIssuer(
            issuer: issuer, authorizationServer: server,
            displayName: issuerDisplay?.name, displayDirection: issuerDisplay?.direction,
            issuerLogo: issuerDisplay?.logo,
            credentialEndpoint: credentialEndpoint,
            deferredCredentialEndpoint: deferredCredentialEndpoint,
            notificationEndpoint: notificationEndpoint,
            nonceEndpoint: nonceEndpoint, tokenEndpoint: tokenEndpoint,
            authorizationEndpoint: authorizationEndpoint,
            pushedAuthorizationRequestEndpoint: pushedAuthorizationRequestEndpoint,
            challengeEndpoint: challengeEndpoint,
            supportsAuthorizationDetails: supportsAuthorizationDetails,
            advertisesAuthorizationServers: advertisesAuthorizationServers,
            supportsDPoP: supportsDPoP, supportsWalletAttestation: supportsWalletAttestation,
            configuration: configuration, additionalConfigurations: Array(supported.dropFirst()))
    }

    private static func advertisedEndpoint(_ value: Any?, _ name: String) throws -> URL {
        guard let text = value as? String, let url = URL(string: text),
              (try? WalletHTTP.requireHTTPS(url, name)) != nil,
              url.fragment == nil
        else { throw WalletError.invalidIssuer("\(name) is missing or not an https URL.") }
        return url
    }

    /// Reject required JWE at preview time. Otherwise the one-time code would be spent before
    /// this wallet discovers that it cannot make the required request or decrypt the response.
    private static func requireSupportedEncryption(in metadata: [String: Any]) throws {
        for name in ["credential_request_encryption", "credential_response_encryption"] {
            guard let value = metadata[name] else { continue }
            guard let object = value as? [String: Any],
                  let required = object["encryption_required"] as? NSNumber,
                  CFGetTypeID(required) == CFBooleanGetTypeID() else {
                throw WalletError.invalidIssuer("The \(name) metadata is malformed.")
            }
            if required.boolValue { throw WalletError.unsupportedCredentialEncryption }
        }
    }

    /// nil when the configuration is neither supported dc+sd-jwt nor supported mso_mdoc.
    private static func configuration(
        id: String, raw: [String: Any], languages: [String],
        keyAttestationRequirements: KeyAttestationRequirements?
    ) -> VerifiedConfiguration? {
        guard let format = raw["format"] as? String else { return nil }
        let typeIdentifier: String
        if format == "dc+sd-jwt" {
            // vct is shown verbatim on the detail screen, so it must already be clean display text.
            guard let vct = raw["vct"] as? String,
                  sanitize(vct, maxLength: 512) == vct,
                  (raw["cryptographic_binding_methods_supported"] as? [String])?.contains("jwk") == true,
                  (raw["credential_signing_alg_values_supported"] as? [Any])?.contains(where: { ($0 as? String) == "ES256" }) == true
            else { return nil }
            typeIdentifier = vct
        } else if format == MdocVerifier.formatIdentifier {
            guard let doctype = raw["doctype"] as? String,
                  sanitize(doctype, maxLength: 512) == doctype,
                  let bindingMethods = raw["cryptographic_binding_methods_supported"] as? [String],
                  bindingMethods.contains("cose_key") || bindingMethods.contains("jwk"),
                  let signingAlgs = raw["credential_signing_alg_values_supported"] as? [Any],
                  signingAlgs.contains(where: { alg in
                      if let s = alg as? String { return s == "ES256" }
                      if let n = alg as? NSNumber,
                         CFGetTypeID(n) != CFBooleanGetTypeID(),
                         !CFNumberIsFloatType(n as CFNumber) {
                          return n.int64Value == -7
                      }
                      return false
                  })
            else { return nil }
            typeIdentifier = doctype
        } else {
            return nil
        }
        guard let proofTypes = raw["proof_types_supported"] as? [String: Any],
              let jwtProof = proofTypes["jwt"] as? [String: Any],
              (jwtProof["proof_signing_alg_values_supported"] as? [String])?.contains("ES256") == true
        else { return nil }

        let credentialMetadata = raw["credential_metadata"] as? [String: Any]
        let displaySource = CredentialDisplayMetadata.issuerSource(
            credentialMetadata?["display"] ?? raw["display"], languages: languages)
        let name = localizedName(credentialMetadata?["display"] ?? raw["display"], languages: languages)
            ?? sanitize(id) ?? String(typeIdentifier.prefix(120))
        let claims = (credentialMetadata?["claims"] as? [[String: Any]]) ?? []
        let namedClaims = claims.prefix(64).compactMap { claim -> (String, CredentialTextDirection)? in
            if let shown = localizedName(claim["display"], languages: languages) {
                let direction = CredentialDisplayMetadata.claimSources([claim], languages: languages)
                    .first?.direction ?? .auto
                return (shown, direction)
            }
            let path = (claim["path"] as? [Any])?.compactMap { $0 as? String }
            return path?.last.flatMap(sanitize).map { ($0, .auto) }
        }
        return VerifiedConfiguration(
            id: id, scope: (raw["scope"] as? String).flatMap(validScope),
            vct: typeIdentifier, name: name, claimNames: namedClaims.map(\.0),
            claimNameDirections: namedClaims.map(\.1),
            claimDisplaySources: CredentialDisplayMetadata.claimSources(
                credentialMetadata?["claims"], languages: languages),
            displaySource: displaySource,
            keyAttestationRequirements: keyAttestationRequirements,
            format: format)
    }

    private static func validScope(_ value: String) -> String? {
        guard !value.isEmpty, value.utf8.count <= 256,
              value.utf8.allSatisfy({ $0 == 0x21 || (0x23...0x5B).contains($0) || (0x5D...0x7E).contains($0) })
        else { return nil }
        return value
    }

    private static func parseKeyAttestationRequirements(_ value: Any) throws -> KeyAttestationRequirements {
        guard let object = value as? [String: Any] else {
            throw WalletError.invalidIssuer("The key attestation requirements are malformed.")
        }
        func accepted(_ name: String) throws -> Set<String> {
            guard let value = object[name] else { return [] }
            guard let values = value as? [String], !values.isEmpty,
                  values.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 128 }) else {
                throw WalletError.invalidIssuer("The key attestation \(name) requirement is malformed.")
            }
            return Set(values)
        }
        return try KeyAttestationRequirements(
            acceptedKeyStorage: accepted("key_storage"),
            acceptedUserAuthentication: accepted("user_authentication"))
    }

    // MARK: Display text

    /// Picks the `name` of a `[{name, locale}]` list: exact locale, same language, `en`, no locale, first.
    static func localizedName(_ value: Any?, languages: [String]) -> String? {
        guard let entries = value as? [[String: Any]] else { return nil }
        let named = entries.compactMap { entry -> (name: String, locale: String?)? in
            guard let name = (entry["name"] as? String).flatMap(sanitize) else { return nil }
            return (name, (entry["locale"] as? String)?.lowercased())
        }
        func language(_ tag: String) -> String { tag.lowercased().split(whereSeparator: { $0 == "-" || $0 == "_" }).first.map(String.init) ?? "" }
        for preferred in languages {
            let tag = preferred.lowercased().replacingOccurrences(of: "_", with: "-")
            if let match = named.first(where: { $0.locale == tag }) { return match.name }
            if let match = named.first(where: { $0.locale.map(language) == language(tag) }) { return match.name }
        }
        if let match = named.first(where: { $0.locale.map(language) == "en" }) { return match.name }
        return (named.first(where: { $0.locale == nil }) ?? named.first)?.name
    }

    /// Issuer-supplied text is shown to the user: drop control characters, cap the length.
    static func sanitize(_ text: String) -> String? { sanitize(text, maxLength: 120) }

    static func sanitize(_ text: String, maxLength: Int) -> String? {
        let cleaned = String(text.unicodeScalars.filter {
            !CharacterSet.controlCharacters.contains($0) && $0.properties.generalCategory != .format
        })
            .trimmingCharacters(in: .whitespaces)
        return cleaned.isEmpty ? nil : String(cleaned.prefix(maxLength))
    }
}
