import CryptoKit
import Foundation
import Testing
@testable import AuthrimKeyring

nonisolated private struct IdentityWalletProvider: WalletAttestationProvider {
    var attested: Box<[[String: String]]>?
    func supports(issuer: URL) -> Bool { issuer.absoluteString == TestIssuer.base }
    func attestation(for clientKey: PublicJWK, issuer: URL) async throws -> WalletClientAttestation {
        attested?.value.append(clientKey.proofMembers)
        return WalletClientAttestation(jwt: "stub-wallet-attestation", clientID: "keyring-ios")
    }
}

/// One key per issuer for the life of the test, as the Keychain store gives on a device.
nonisolated private final class MemoryInstanceKeys: WalletInstanceKeyStore, @unchecked Sendable {
    private let lock = NSLock()
    private var keys: [URL: WalletDPoPKey] = [:]
    func key(for issuer: URL) throws -> WalletDPoPKey {
        try lock.withLock {
            if let key = keys[issuer] { return key }
            let key = try WalletDPoPKey()
            keys[issuer] = key
            return key
        }
    }
}

nonisolated private struct IdentityKeyProvider: KeyAttestationProvider {
    let scalar: Data
    func supports(issuer: URL) -> Bool { issuer.absoluteString == TestIssuer.base }
    func attestation(for holderKey: PublicJWK, nonce: String?, issuer: URL) async throws -> String {
        guard let nonce else { throw WalletError.unsupportedKeyAttestation }
        let signer = try P256.Signing.PrivateKey(rawRepresentation: scalar)
        let now = Int(Date().timeIntervalSince1970)
        return try JWS.make(
            header: ["alg": "ES256", "typ": "key-attestation+jwt", "x5c": [KeyAttestationVerifierTests.leaf]],
            payload: ["iat": now - 10, "exp": now + 3_600, "nonce": nonce, "attested_keys": [holderKey.proofMembers],
                      "key_storage": ["iso_18045_high"], "user_authentication": ["iso_18045_high"]]
        ) { try signer.signature(for: $0).rawRepresentation }
    }
}

nonisolated private struct IdentityKeyTrust: KeyAttestationTrustSource {
    let root: Data
    func trustedRoots(for attestation: String, issuer: URL) async throws -> [Data] { [root] }
}

/// Plays the browser: returns the redirect the authorization server would send, built from the state of the PAR.
@MainActor
private final class IdentityBrowser: AuthorizationBrowser {
    var respond: @MainActor (_ state: String) -> String = { "code=AUTH-CODE&state=\($0)&iss=\(IdentityBrowser.iss)" }
    var opened = 0
    nonisolated static var iss: String { TestIssuer.base.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? "" }
    func authorize(_ url: URL, redirectURI: URL) async throws -> URL {
        opened += 1
        let body = String(decoding: StubURLProtocol.body(of: TestIssuer.base + "/par") ?? Data(), as: UTF8.self)
        let state = URLComponents(string: "https://x.test/?" + body)?.queryItems?.first { $0.name == "state" }?.value ?? ""
        return URL(string: redirectURI.absoluteString + "?" + respond(state))!
    }
}

/// `AuthrimIdentityCredential` over HAIP: the same flow as the admin credential, a credential without
/// `sub`, each claim selectively disclosed, and the server's refusals. Serialized: the stub registry is shared.
extension StubbedNetworkTests {
@Suite(.serialized)
struct AuthrimIdentityIssuanceTests {
    static let base = TestIssuer.base
    static let redirect = URL(string: "https://keyring.example.net/oauth/callback")!
    static let credentialURL = base + "/vci/credential"
    static let claims: [(String, String)] = [
        ("given_name", "Taro"), ("family_name", "Yamada"), ("email", "taro@example.com"), ("birthdate", "1990-05-17"),
    ]

    init() { StubURLProtocol.reset() }

    private struct Harness {
        let client: OpenID4VCIClient
        let browser: IdentityBrowser
        let store: any CredentialStore
        let signers: Box<[TestSigner]>
        let deleted: Box<[String]>
        let offer: String
    }

    private static var leaf: P256.Signing.PrivateKey {
        try! P256.Signing.PrivateKey(rawRepresentation: Data(base64Encoded: AuthrimPKIFixture.leafScalar)!)
    }

    /// The issuer's identity credential as the server signs it: `x5c`, no `sub`, one disclosure per claim.
    static func identityCredential(holder: PublicJWK, claims: [(String, String)] = claims) throws -> String {
        var digests: [String] = [], disclosures: [String] = []
        for (index, claim) in claims.enumerated() {
            let disclosure = Base64URL.encode(try JSONSerialization.data(withJSONObject: ["salt\(index)", claim.0, claim.1]))
            disclosures.append(disclosure)
            digests.append(Base64URL.encode(Data(SHA256.hash(data: Data(disclosure.utf8)))))
        }
        let now = Int(Date().timeIntervalSince1970)
        let payload: [String: Any] = [
            "iss": base, "vct": AuthrimCATrustSource.identityVCT, "iat": now, "exp": now + 365 * 86_400,
            "_sd_alg": "sha-256", "_sd": digests, "cnf": ["jwk": holder.proofMembers],
        ]
        let jwt = try JWS.make(
            header: ["alg": "ES256", "typ": "dc+sd-jwt", "x5c": [AuthrimPKIFixture.leaf, AuthrimPKIFixture.issuingCA]],
            payload: payload) { try leaf.signature(for: $0).rawRepresentation }
        return jwt + "~" + disclosures.map { $0 + "~" }.joined()
    }

    /// The server. `listed: false` leaves the configuration out, as a tenant that did not enable it does.
    /// `credential` answers the n-th (1-based) credential request, or nil for the normal credential.
    private func stubServer(
        listed: Bool = true, configurationID: String = "AuthrimIdentityCredential",
        vct: String = AuthrimCATrustSource.identityVCT, claims: [(String, String)] = AuthrimIdentityIssuanceTests.claims,
        par: StubURLProtocol.Reply? = nil, credential: ((Int) -> StubURLProtocol.Reply?)? = nil
    ) throws {
        let base = Self.base
        var metadata = TestIssuer.issuerMetadata(servers: [base])
        let names: [(String, String)] = [("given_name", "Given Name"), ("family_name", "Family Name"), ("email", "Email"), ("birthdate", "Date of Birth")]
        let configuration: [String: Any] = [
            "format": "dc+sd-jwt", "scope": "authrim_identity_credential", "vct": vct,
            "cryptographic_binding_methods_supported": ["jwk"], "credential_signing_alg_values_supported": ["ES256"],
            "proof_types_supported": ["jwt": [
                "proof_signing_alg_values_supported": ["ES256"],
                "key_attestations_required": ["key_storage": ["iso_18045_high"]],
            ]],
            "credential_metadata": [
                "display": [["name": "Authrim Identity Credential", "locale": "en", "background_color": "#1E3A8A", "text_color": "#FFFFFF"]],
                "claims": names.map { ["path": [$0.0], "display": [["name": $0.1, "locale": "en"]]] },
            ],
        ]
        metadata["credential_configurations_supported"] = listed ? [configurationID: configuration] : [String: Any]()
        StubURLProtocol.on("GET", base + "/.well-known/openid-credential-issuer", json: metadata)
        StubURLProtocol.on("GET", base + "/.well-known/oauth-authorization-server", json: [
            "issuer": base, "token_endpoint": base + "/token", "authorization_endpoint": base + "/authorize",
            "pushed_authorization_request_endpoint": base + "/par",
            "grant_types_supported": ["authorization_code"], "response_types_supported": ["code"],
            "code_challenge_methods_supported": ["S256"], "authorization_response_iss_parameter_supported": true,
            "dpop_signing_alg_values_supported": ["ES256"], "token_endpoint_auth_methods_supported": ["attest_jwt_client_auth"],
        ])
        if let par {
            StubURLProtocol.on("POST", base + "/par") { _ in par }
        } else {
            StubURLProtocol.on("POST", base + "/par", json: ["request_uri": "urn:par:1", "expires_in": 90], status: 201)
        }
        StubURLProtocol.on("POST", base + "/token", json: ["access_token": "AT", "token_type": "DPoP"])
        StubURLProtocol.on("POST", base + "/vci/nonce", json: ["c_nonce": "NONCE-1"])
        let calls = Box(0)
        StubURLProtocol.on("POST", Self.credentialURL) { _ in
            calls.value += 1
            if let reply = credential?(calls.value) { return reply }
            guard let body = StubURLProtocol.body(of: Self.credentialURL),
                  let object = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
                  let proofText = ((object["proofs"] as? [String: Any])?["jwt"] as? [String])?.first,
                  let proof = JWS.parse(proofText), let jwk = proof.header["jwk"] as? [String: Any],
                  let holder = PublicJWK(from: jwk),
                  let text = try? Self.identityCredential(holder: holder, claims: claims),
                  let data = try? JSONSerialization.data(withJSONObject: ["credentials": [["credential": text]]])
            else { return .init(status: 500) }
            return .init(headers: ["Content-Type": "application/json"], body: data)
        }
    }

    private static func refusal(_ status: Int, _ error: String, _ description: String? = nil) -> StubURLProtocol.Reply {
        var object = ["error": error]
        if let description { object["error_description"] = description }
        return .init(status: status, headers: ["Content-Type": "application/json"],
                     body: (try? JSONSerialization.data(withJSONObject: object)) ?? Data())
    }

    @MainActor
    private func harness(
        store: (any CredentialStore)? = nil, instanceKeys: (any WalletInstanceKeyStore)? = nil,
        attested: Box<[[String: String]]>? = nil
    ) throws -> Harness {
        let pinned = try #require(Data(base64Encoded: AuthrimPKIFixture.root))
        let keyScalar = try #require(Data(base64Encoded: KeyAttestationVerifierTests.scalar))
        let keyRoot = try #require(Data(base64Encoded: KeyAttestationVerifierTests.root))
        let store = store ?? MemoryStore()
        let signers = Box<[TestSigner]>([]), deleted = Box<[String]>([])
        let browser = IdentityBrowser()
        let client = OpenID4VCIClient(
            http: WalletHTTP.inProcessStub(), store: store,
            makeKey: { tag in
                let signer = TestSigner(tag: tag, key: P256.Signing.PrivateKey())
                signers.value.append(signer)
                return signer
            },
            deleteKey: { deleted.value.append($0) },
            now: { Date() }, languages: { ["en"] },
            keyAttestationProvider: IdentityKeyProvider(scalar: keyScalar),
            keyAttestationTrustSource: IdentityKeyTrust(root: keyRoot),
            walletAttestationProvider: IdentityWalletProvider(attested: attested),
            instanceKeys: instanceKeys,
            // The build's trust source with its default types, as the app configures it.
            issuerCertificateTrustSource: AuthrimCATrustSource(roots: [pinned]),
            authorizationBrowser: browser, redirectURI: Self.redirect, credentialRetryDelay: .milliseconds(1))
        let offer = try #require(IdentityCredential.offer(issuer: URL(string: Self.base)!))
        return Harness(client: client, browser: browser, store: store, signers: signers, deleted: deleted, offer: offer)
    }

    private func par() throws -> [String: String] {
        let data = try #require(StubURLProtocol.body(of: Self.base + "/par"))
        let items = URLComponents(string: "https://x.test/?" + String(decoding: data, as: UTF8.self))?.queryItems ?? []
        return Dictionary(uniqueKeysWithValues: items.compactMap { item in item.value.map { (item.name, $0) } })
    }

    private func old(issuedAt: TimeInterval = -86_400, vct: String = AuthrimCATrustSource.identityVCT,
                     issuer: String = TestIssuer.base, email: String = "taro@example.com") -> StoredCredential {
        IdentityCredentialTests.stored(
            vct: vct, issuer: URL(string: issuer)!, issuedAt: Date().addingTimeInterval(issuedAt),
            keyTag: "old-" + UUID().uuidString, claims: ["email": email])
    }

    // MARK: Issuance

    /// The issuer keeps one credential per wallet instance and knows the instance by the attested key.
    @Test @MainActor func asksAgainWithTheSameInstanceKey() async throws {
        try stubServer()
        let attested = Box<[[String: String]]>([])
        let h = try harness(instanceKeys: MemoryInstanceKeys(), attested: attested)
        _ = try await h.client.issue(try await h.client.preview(offer: h.offer), transactionCode: nil)
        _ = try await h.client.issue(try await h.client.preview(offer: h.offer), transactionCode: nil)
        #expect(attested.value.count == 2 && attested.value[0] == attested.value[1])

        // Without a store every session has its own key (issuers that are not attested, and tests).
        let fresh = Box<[[String: String]]>([])
        let other = try harness(attested: fresh)
        _ = try await other.client.issue(try await other.client.preview(offer: other.offer), transactionCode: nil)
        #expect(fresh.value.count == 1 && fresh.value[0] != attested.value[0])
    }

    @Test @MainActor func issuesTheIdentityCredentialWithoutSubAndTrustsItsChain() async throws {
        try stubServer()
        let h = try harness()
        let preview = try await h.client.preview(offer: h.offer)
        #expect(preview.authorizationRequired && preview.credentialConfigurationId == "AuthrimIdentityCredential")
        #expect(preview.claimNames == ["Given Name", "Family Name", "Email", "Date of Birth"])
        #expect(preview.transactionCode == nil && !preview.renewsCredential)
        let stored = try await h.client.issue(preview, transactionCode: nil)

        // The identity scope alone, no authorization details, no issuer_state.
        let fields = try par()
        #expect(fields["scope"] == "authrim_identity_credential")
        #expect(fields["authorization_details"] == nil && fields["issuer_state"] == nil)
        #expect(fields["resource"] == Self.base)
        #expect(h.browser.opened == 1)

        #expect(stored.vct == AuthrimCATrustSource.identityVCT && stored.isIdentityCredential)
        #expect(stored.claims["given_name"] == "Taro" && stored.claims["birthdate"] == "1990-05-17")
        #expect(stored.claims["sub"] == nil && stored.claims.count == 4)
        #expect(HolderKeyRenewal.subject(ofSDJWT: stored.sdJwt) == nil)
        #expect(stored.credentialDisplay?.claimDisplays?.map(\.label) == ["Given Name", "Family Name", "Email", "Date of Birth"])
        #expect(stored.secondFactorRegisteredAt == nil && stored.confirmedAt == nil)
        #expect(StubURLProtocol.requests(to: Self.base + "/.well-known/jwt-vc-issuer").isEmpty)
        let items = try h.store.loadAll()
        #expect(items == [stored] && stored.keyTag == h.signers.value.last?.tag && h.deleted.value.isEmpty)
    }

    @Test @MainActor func acceptsACredentialWithOnlySomeClaims() async throws {
        try stubServer(claims: [("email", "taro@example.com")])
        let h = try harness()
        let stored = try await h.client.issue(try await h.client.preview(offer: h.offer), transactionCode: nil)
        #expect(stored.claims == ["email": "taro@example.com"])
        #expect(stored.summary == "taro@example.com")
    }

    @Test @MainActor func issuingAgainReplacesTheOlderIdentityCredentialOnly() async throws {
        try stubServer()
        let store = MemoryStore()
        let older = old(), adminHere = old(vct: AuthrimCATrustSource.adminVCT)
        let elsewhere = old(issuer: "https://other.example.com")
        store.items = [older, adminHere, elsewhere]
        let h = try harness(store: store)
        let stored = try await h.client.issue(try await h.client.preview(offer: h.offer), transactionCode: nil)
        #expect(Set(store.items.map(\.id)) == [adminHere.id, elsewhere.id, stored.id])
        // The new credential has its own key; nothing here deletes a key behind the store's back.
        #expect(stored.keyTag != older.keyTag && h.deleted.value.isEmpty)
    }

    @Test @MainActor func aFailedRemovalDoesNotFailTheIssuance() async throws {
        try stubServer()
        let store = FlakyDeleteStore()
        let older = old()
        store.items = [older]
        store.failing = [older.id]
        let h = try harness(store: store)
        let stored = try await h.client.issue(try await h.client.preview(offer: h.offer), transactionCode: nil)
        #expect(Set(store.items.map(\.id)) == [older.id, stored.id])
    }

    @Test @MainActor func anOfferLinkCannotMakeItReuseTheKeyOfAnIdentityCredential() async throws {
        try stubServer()
        let store = MemoryStore()
        let signer = TestSigner(tag: "old-key", key: P256.Signing.PrivateKey())
        var held = old()
        held = StoredCredential(
            id: held.id, issuer: held.issuer, issuerDisplayName: nil, credentialConfigurationId: held.credentialConfigurationId,
            vct: held.vct, credentialName: held.credentialName, claims: [:], issuedAt: held.issuedAt, expiresAt: nil,
            keyTag: signer.tag, confirmationCode: "A", sdJwt: try Self.identityCredential(holder: signer.publicJWK))
        store.items = [held]
        let h = try harness(store: store)
        let hint = Base64URL.encode(signer.publicJWK.thumbprint)
        let preview = try await h.client.preview(offer: h.offer + "&authrim_renew_holder_jkt=\(hint)")
        #expect(!preview.renewsCredential)
        let stored = try await h.client.issue(preview, transactionCode: nil)
        #expect(stored.keyTag != signer.tag && h.signers.value.count == 1)
    }


    private func offer(_ id: String, state: String? = nil) throws -> String {
        var grant: [String: Any] = [:]
        if let state { grant["issuer_state"] = state }
        let object: [String: Any] = ["credential_issuer": Self.base, "credential_configuration_ids": [id],
                                     "grants": ["authorization_code": grant]]
        let json = String(decoding: try JSONSerialization.data(withJSONObject: object), as: UTF8.self)
        return "haip-vci://?credential_offer=" + json.addingPercentEncoding(withAllowedCharacters: .alphanumerics)!
    }

    @Test @MainActor func anotherPersonsIdentityCredentialIsKept() async throws {
        try stubServer()
        let store = MemoryStore()
        let samePerson = old(), someoneElse = old(email: "hanako@example.com")
        store.items = [samePerson, someoneElse]
        let h = try harness(store: store)
        let stored = try await h.client.issue(try await h.client.preview(offer: h.offer), transactionCode: nil)
        #expect(Set(store.items.map(\.id)) == [someoneElse.id, stored.id])
    }

    @Test @MainActor func aRefusalOfAnOfferWithASingleUseGrantIsASpentOffer() async throws {
        try stubServer(credential: { _ in Self.refusal(400, "invalid_credential_request", "claims_changed") })
        let h = try harness()
        let preview = try await h.client.preview(offer: try offer("AuthrimIdentityCredential", state: "S"))
        await #expect(throws: WalletError.self) { _ = try await h.client.issue(preview, transactionCode: nil) }
        do { _ = try await h.client.issue(preview, transactionCode: nil) } catch let error as WalletError {
            // The pending offer is gone, as before.
            #expect(error == .invalidIssuer("This offer is no longer available. Scan it again."))
        }
        // The first failure was reported as a consumed offer, not as the issuer's refusal.
        StubURLProtocol.reset()
        try stubServer(credential: { _ in Self.refusal(400, "invalid_credential_request", "claims_changed") })
        let h2 = try harness()
        let preview2 = try await h2.client.preview(offer: try offer("AuthrimIdentityCredential", state: "S"))
        do { _ = try await h2.client.issue(preview2, transactionCode: nil); Issue.record("no error") } catch let error as WalletError {
            if case .offerConsumed = error {} else { Issue.record("got \(error)") }
        }
    }

    @Test @MainActor func theSameTokenRetryIsForTheIdentityCredentialOnly() async throws {
        try stubServer(configurationID: "other", vct: AuthrimCATrustSource.adminVCT,
                       credential: { _ in Self.refusal(424, "temporarily_unavailable") })
        let h = try harness()
        let preview = try await h.client.preview(offer: try offer("other"))
        await #expect(throws: WalletError.issuerUnavailable) { _ = try await h.client.issue(preview, transactionCode: nil) }
        #expect(StubURLProtocol.requests(to: Self.credentialURL).count == 1)
    }

    @Test @MainActor func theWalletInitiatedEntryRefusesAnotherTypeBeforeAuthorizing() async throws {
        try stubServer(vct: AuthrimCATrustSource.adminVCT)
        let h = try harness()
        await #expect(throws: WalletError.self) { _ = try await h.client.preview(offer: h.offer) }
        #expect(StubURLProtocol.requests(to: Self.base + "/par").isEmpty && h.browser.opened == 0)
    }

    // MARK: Refusals

    @Test @MainActor func saysWhenTheIssuerDoesNotListTheCredential() async throws {
        try stubServer(listed: false)
        let h = try harness()
        await #expect(throws: WalletError.credentialNotOffered) { _ = try await h.client.preview(offer: h.offer) }
        #expect(StubURLProtocol.requests(to: Self.base + "/par").isEmpty)
    }

    @Test @MainActor func mapsTheAuthorizationServersRefusalOfTheScope() async throws {
        for (reply, expected) in [
            (Self.refusal(400, "invalid_scope", "Scope not allowed for this client"), WalletError.credentialNotOffered),
            (Self.refusal(503, "temporarily_unavailable", "The credential issuance setting is temporarily unavailable"), .issuerUnavailable),
        ] {
            StubURLProtocol.reset()
            try stubServer(par: reply)
            let h = try harness()
            let preview = try await h.client.preview(offer: h.offer)
            await #expect(throws: expected) { _ = try await h.client.issue(preview, transactionCode: nil) }
            #expect(h.browser.opened == 0 && StubURLProtocol.requests(to: Self.base + "/token").isEmpty)
            // Nothing was spent: the same preview can be tried again.
            await #expect(throws: expected) { _ = try await h.client.issue(preview, transactionCode: nil) }
        }
    }

    @Test @MainActor func mapsTheAuthorizeRedirectErrors() async throws {
        for (query, expected) in [
            ("error=access_denied&state=%@&iss=%@", WalletError.authorizationDenied),
            ("error=server_error&state=%@&iss=%@", .issuerUnavailable),
        ] {
            StubURLProtocol.reset()
            try stubServer()
            let h = try harness()
            h.browser.respond = { String(format: query, $0, IdentityBrowser.iss) }
            let preview = try await h.client.preview(offer: h.offer)
            await #expect(throws: expected) { _ = try await h.client.issue(preview, transactionCode: nil) }
            #expect(StubURLProtocol.requests(to: Self.base + "/token").isEmpty && h.store.isEmpty)
        }
    }

    @Test @MainActor func mapsTheCredentialEndpointRefusalsAndKeepsTheOfferForAnotherTry() async throws {
        let cases: [(StubURLProtocol.Reply, WalletError)] = [
            (Self.refusal(400, "invalid_credential_request", "claims_changed"), .credentialRefused(.claimsChanged)),
            (Self.refusal(400, "invalid_credential_request", "not_eligible"), .credentialRefused(.notEligible)),
            (Self.refusal(400, "invalid_credential_request", "key_storage_insufficient"), .credentialRefused(.keyStorageInsufficient)),
            (Self.refusal(400, "invalid_proof"), .credentialRefused(.invalidProof)),
            (Self.refusal(503, "temporarily_unavailable"), .issuerUnavailable),
        ]
        for (reply, expected) in cases {
            StubURLProtocol.reset()
            try stubServer(credential: { _ in reply })
            let h = try harness()
            let preview = try await h.client.preview(offer: h.offer)
            await #expect(throws: expected) { _ = try await h.client.issue(preview, transactionCode: nil) }
            // Nothing saved, the key of the attempt deleted, and no spent-offer error.
            #expect(h.store.isEmpty && Set(h.deleted.value) == Set(h.signers.value.map(\.tag)))
            // The authorization starts again from the same preview.
            await #expect(throws: expected) { _ = try await h.client.issue(preview, transactionCode: nil) }
            #expect(h.browser.opened == 2, Comment(rawValue: "\(expected)"))
        }
    }

    @Test @MainActor func retriesATemporarilyUnavailableCredentialEndpointWithTheSameToken() async throws {
        try stubServer(credential: { $0 < 3 ? Self.refusal(424, "temporarily_unavailable") : nil })
        let h = try harness()
        let stored = try await h.client.issue(try await h.client.preview(offer: h.offer), transactionCode: nil)
        let requests = StubURLProtocol.requests(to: Self.credentialURL)
        #expect(requests.count == 3 && stored.isIdentityCredential)
        #expect(Set(requests.map { $0.value(forHTTPHeaderField: "Authorization") }) == ["DPoP AT"])
        #expect(StubURLProtocol.requests(to: Self.base + "/token").count == 1)
        // Each attempt carries a fresh DPoP proof.
        #expect(Set(requests.compactMap { $0.value(forHTTPHeaderField: "DPoP") }).count == 3)
    }

    @Test @MainActor func givesUpOnAnEndpointThatStaysUnavailable() async throws {
        try stubServer(credential: { _ in Self.refusal(424, "temporarily_unavailable") })
        let h = try harness()
        let preview = try await h.client.preview(offer: h.offer)
        await #expect(throws: WalletError.issuerUnavailable) { _ = try await h.client.issue(preview, transactionCode: nil) }
        #expect(StubURLProtocol.requests(to: Self.credentialURL).count == 3 && h.store.isEmpty)
    }
}
}

private extension CredentialStore {
    var isEmpty: Bool { ((try? loadAll()) ?? [StoredCredential]()).isEmpty }
}
