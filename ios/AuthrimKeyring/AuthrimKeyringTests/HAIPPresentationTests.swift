import CryptoKit
import Foundation
import Testing
@testable import AuthrimKeyring

struct HAIPPresentationTests {
    // MARK: - Helpers

    private func makeDisclosure(_ array: [Any]) throws -> (raw: String, digest: String) {
        let data = try JSONSerialization.data(withJSONObject: array)
        let raw = Base64URL.encode(data)
        let digest = Base64URL.encode(Data(SHA256.hash(data: Data(raw.utf8))))
        return (raw, digest)
    }

    /// Builds a realistic EUDI PID SD-JWT VC with top-level, nested object (`address`), and
    /// selectively disclosed array (`nationalities`) claims.
    private func makePIDCredential() throws -> (
        credential: StoredCredential,
        disclosures: (
            givenName: String,
            familyName: String,
            birthdate: String,
            address: String,
            locality: String,
            street: String,
            nationalities: String,
            natFR: String,
            natDE: String
        )
    ) {
        let dGiven = try makeDisclosure(["s1", "given_name", "Jean"])
        let dFamily = try makeDisclosure(["s2", "family_name", "Dupont"])
        let dBirth = try makeDisclosure(["s3", "birthdate", "1980-05-23"])

        let dLocality = try makeDisclosure(["s4", "locality", "Paris"])
        let dStreet = try makeDisclosure(["s5", "street_address", "10 Rue de Rivoli"])
        let dAddress = try makeDisclosure(["s6", "address", ["_sd": [dLocality.digest, dStreet.digest]]])

        let dNatFR = try makeDisclosure(["s7", "FR"])
        let dNatDE = try makeDisclosure(["s8", "DE"])
        let dNationalities = try makeDisclosure([
            "s9", "nationalities",
            [["...": dNatFR.digest], ["...": dNatDE.digest]],
        ])

        let issuerKey = P256.Signing.PrivateKey()
        let payload: [String: Any] = [
            "iss": "https://www.certification.openid.net/test/a/authrim-keyring-vci-wallet/",
            "vct": "urn:eudi:pid:1",
            "iat": Int(Date().timeIntervalSince1970) - 60,
            "exp": Int(Date().timeIntervalSince1970) + 3600,
            "_sd_alg": "sha-256",
            "_sd": [dGiven.digest, dFamily.digest, dBirth.digest, dAddress.digest, dNationalities.digest],
        ]
        let issuerJWT = try JWS.make(header: ["alg": "ES256", "typ": "dc+sd-jwt"], payload: payload) { msg in
            try issuerKey.signature(for: msg).rawRepresentation
        }
        let all = [
            dGiven.raw, dFamily.raw, dBirth.raw,
            dAddress.raw, dLocality.raw, dStreet.raw,
            dNationalities.raw, dNatFR.raw, dNatDE.raw,
        ]
        let sdJwt = ([issuerJWT] + all).joined(separator: "~") + "~"
        let cred = StoredCredential(
            id: UUID(),
            issuer: URL(string: "https://www.certification.openid.net/test/a/authrim-keyring-vci-wallet/")!,
            issuerDisplayName: "OIDF Test Issuer",
            credentialConfigurationId: "eu.europa.ec.eudi.pid.1",
            vct: "urn:eudi:pid:1",
            credentialName: "Fake PID",
            claims: ["given_name": "Jean", "family_name": "Dupont"],
            issuedAt: Date(),
            expiresAt: Date().addingTimeInterval(3600),
            keyTag: "tag-pid",
            confirmationCode: "ABCD-EFGH",
            sdJwt: sdJwt)
        return (
            cred,
            (dGiven.raw, dFamily.raw, dBirth.raw, dAddress.raw, dLocality.raw, dStreet.raw, dNationalities.raw, dNatFR.raw, dNatDE.raw)
        )
    }

    private func makeEncryptionJWK(kid: String = "enc-1") -> [String: Any] {
        let priv = P256.KeyAgreement.PrivateKey()
        let pub = PublicJWK(x963: priv.publicKey.x963Representation)!
        return [
            "kty": "EC",
            "crv": "P-256",
            "use": "enc",
            "alg": "ECDH-ES",
            "kid": kid,
            "x": pub.x,
            "y": pub.y,
        ]
    }

    private func makeValidLink(method: String? = nil) throws -> HAIPPresentationLink {
        let hash = Base64URL.encode(Data(repeating: 0xAB, count: 32))
        var text = "openid4vp://?client_id=x509_hash:\(hash)&request_uri=https://www.certification.openid.net/test/a/authrim-keyring-vp-haip/requesturi/abc"
        if let method { text += "&request_uri_method=\(method)" }
        return try HAIPPresentationLink(text)
    }

    // MARK: - Selective Disclosure Tests

    @Test func selectiveDisclosureTopLevelNestedArrayAndAll() throws {
        let (cred, d) = try makePIDCredential()

        // 1. Fewer claims than available (only given_name + family_name)
        let top = try #require(SDJWTSelectiveDisclosure.select(
            from: cred.sdJwt,
            claims: [
                DCQLClaimQuery(id: nil, path: [.key("given_name")], allowedValuesJSON: nil),
                DCQLClaimQuery(id: nil, path: [.key("family_name")], allowedValuesJSON: nil),
            ]))
        #expect(top.disclosures == [d.givenName, d.familyName])

        // 2. Absent `claims` -> disclose zero selective disclosures (OID4VP 1.0 §6.4.1)
        let omitted = try #require(SDJWTSelectiveDisclosure.select(from: cred.sdJwt, claims: nil))
        #expect(omitted.disclosures.isEmpty)

        // 3. Nested object member (`address.locality` -> includes `address` + `locality`, excludes `street_address`)
        let nested = try #require(SDJWTSelectiveDisclosure.select(
            from: cred.sdJwt,
            claims: [DCQLClaimQuery(id: nil, path: [.key("address"), .key("locality")], allowedValuesJSON: nil)]))
        #expect(nested.disclosures == [d.address, d.locality])

        // 4. Array index (`nationalities[0]` -> includes `nationalities` + `FR`, excludes `DE`)
        let arrIndex = try #require(SDJWTSelectiveDisclosure.select(
            from: cred.sdJwt,
            claims: [DCQLClaimQuery(id: nil, path: [.key("nationalities"), .index(0)], allowedValuesJSON: nil)]))
        #expect(arrIndex.disclosures == [d.nationalities, d.natFR])

        // 5. Array all elements (`nationalities[null]` -> includes `nationalities` + `FR` + `DE`)
        let arrAll = try #require(SDJWTSelectiveDisclosure.select(
            from: cred.sdJwt,
            claims: [DCQLClaimQuery(id: nil, path: [.key("nationalities"), .allElements], allowedValuesJSON: nil)]))
        #expect(arrAll.disclosures == [d.nationalities, d.natFR, d.natDE])

        // 6. Missing claim -> nil
        let missing = SDJWTSelectiveDisclosure.select(
            from: cred.sdJwt,
            claims: [DCQLClaimQuery(id: nil, path: [.key("does_not_exist")], allowedValuesJSON: nil)])
        #expect(missing == nil)
    }

    // MARK: - Link & Request Validation Tests

    @Test func linkRejectsInvalidClientIdPrefixAndAcceptsGetAndPost() throws {
        let getLink = try makeValidLink()
        #expect(getLink.method == .get)

        let postLink = try makeValidLink(method: "post")
        #expect(postLink.method == .post)

        #expect(throws: WalletError.self) {
            _ = try HAIPPresentationLink("openid4vp://?client_id=redirect_uri:https://example.com&request_uri=https://example.com/req")
        }
    }

    @Test func validatorHandlesOptionalStateIatExpUnusableKeysAndOptionalCredentialSet() throws {
        let (cred, d) = try makePIDCredential()
        let link = try makeValidLink(method: "post")
        let encJWK = makeEncryptionJWK(kid: "good-enc")
        let payload: [String: Any] = [
            "client_id": link.clientID,
            "aud": "https://self-issued.me/v2",
            "response_type": "vp_token",
            "response_mode": "direct_post.jwt",
            "response_uri": "https://www.certification.openid.net/test/a/authrim-keyring-vp-haip/responseuri",
            "nonce": "o0NTLHDFmbvrlvIjP9nqYr-._~",
            "wallet_nonce": "my-wallet-nonce-123",
            // Intentionally omit state, iat, exp (matching OIDF Suite!)
            "client_metadata": [
                "jwks": [
                    "keys": [
                        ["kty": "RSA", "use": "enc", "n": "abc", "e": "AQAB", "kid": "bad-rsa"],
                        ["kty": "EC", "crv": "P-256", "use": "sig", "x": encJWK["x"]!, "y": encJWK["y"]!, "kid": "bad-sig"],
                        encJWK,
                    ],
                ],
                "encrypted_response_enc_values_supported": ["A128GCM", "A256GCM"],
            ],
            "dcql_query": [
                "credentials": [
                    [
                        "id": "pid",
                        "format": "dc+sd-jwt",
                        "meta": ["vct_values": ["urn:eudi:pid:1"]],
                        "claims": [["path": ["given_name"]]],
                    ],
                    [
                        "id": "optional_mdl",
                        "format": "mso_mdoc",
                        "meta": ["doctype_value": "org.iso.18013.5.1.mDL"],
                    ],
                ],
                "credential_sets": [
                    ["options": [["pid"]], "required": true],
                    ["options": [["optional_mdl"]], "required": false],
                ],
            ],
        ]

        let req = try HAIPPresentationRequestValidator.validate(
            payload: payload,
            link: link,
            verifierHost: "www.certification.openid.net",
            expectedWalletNonce: "my-wallet-nonce-123",
            credentials: [cred],
            now: Date())
        #expect(req.state == nil)
        #expect(req.expiresAt == nil)
        #expect(req.encryptionKeyID == "good-enc")
        #expect(req.enc == "A256GCM")
        #expect(req.answers.count == 1)
        #expect(req.answers[0].queryID == "pid")
        #expect(req.answers[0].selection.disclosures == [d.givenName])
    }

    @Test func validatorRejectsNegativeTestCases() throws {
        let (cred, _) = try makePIDCredential()
        let link = try makeValidLink()
        let base: [String: Any] = [
            "client_id": link.clientID,
            "aud": "https://self-issued.me/v2",
            "response_type": "vp_token",
            "response_mode": "direct_post.jwt",
            "response_uri": "https://www.certification.openid.net/test/a/authrim-keyring-vp-haip/responseuri",
            "nonce": "o0NTLHDFmbvrlvIjP9nqYr-._~",
            "client_metadata": ["jwks": ["keys": [makeEncryptionJWK()]]],
            "dcql_query": [
                "credentials": [[
                    "id": "pid",
                    "format": "dc+sd-jwt",
                    "meta": ["vct_values": ["urn:eudi:pid:1"]],
                ]],
            ],
        ]

        func assertRejected(_ mutate: (inout [String: Any]) -> Void) {
            var copy = base
            mutate(&copy)
            #expect(throws: WalletError.self) {
                _ = try HAIPPresentationRequestValidator.validate(
                    payload: copy, link: link, verifierHost: "www.certification.openid.net",
                    expectedWalletNonce: nil, credentials: [cred], now: Date())
            }
        }

        // redirect_uri with direct_post.jwt
        assertRejected { $0["redirect_uri"] = "https://www.certification.openid.net/cb" }
        // expected_origins with direct_post.jwt
        assertRejected { $0["expected_origins"] = ["https://www.certification.openid.net"] }
        // unknown transaction_data
        assertRejected { $0["transaction_data"] = ["eyJ0eXBlIjoidW5rbm93biJ9"] }
        // missing nonce
        assertRejected { $0.removeValue(forKey: "nonce") }
        // mismatched client_id
        assertRejected { $0["client_id"] = "x509_hash:other" }
        // required non-matching credential
        assertRejected {
            $0["dcql_query"] = [
                "credentials": [[
                    "id": "missing",
                    "format": "dc+sd-jwt",
                    "meta": ["vct_values": ["urn:example:does-not-exist"]],
                ]],
            ]
        }
        // claim not in credential
        assertRejected {
            $0["dcql_query"] = [
                "credentials": [[
                    "id": "pid",
                    "format": "dc+sd-jwt",
                    "meta": ["vct_values": ["urn:eudi:pid:1"]],
                    "claims": [["path": ["nonexistent_claim"]]],
                ]],
            ]
        }
    }
}
