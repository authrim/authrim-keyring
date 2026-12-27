import CryptoKit
import Foundation
import Testing
@testable import AuthrimKeyring

/// Unit tests for OpenID4VP 1.0 + HAIP 1.0 Digital Credentials API (`dc_api.jwt`) presentation:
/// unsigned, signed, and multisigned protocols, SD-JWT VC (`aud: "origin:<origin>"`), and
/// ISO/IEC 18013-5 mdoc (`OpenID4VPDCAPIHandover`).
nonisolated struct HAIPDCAPIPresentationTests {
    private static let now = Date(timeIntervalSince1970: 1_796_000_000) // 2026-11-30 (inside AuthrimPKIFixture validity)
    private static let originURL = URL(string: "https://issuer.example.com/")!
    private static let canonicalOrigin = "https://issuer.example.com"

    private static func makeVerifierEncryptionKey() throws -> (priv: P256.KeyAgreement.PrivateKey, jwk: [String: Any], publicJWK: PublicJWK) {
        let priv = P256.KeyAgreement.PrivateKey()
        let publicJWK = try #require(PublicJWK(x963: priv.publicKey.x963Representation))
        let jwk: [String: Any] = [
            "kty": "EC",
            "crv": "P-256",
            "x": publicJWK.x,
            "y": publicJWK.y,
            "use": "enc",
            "alg": "ECDH-ES",
            "kid": "enc-1",
        ]
        return (priv, jwk, publicJWK)
    }

    private static func makeSDJWTCredential(holderKey: P256.Signing.PrivateKey) throws -> StoredCredential {
        let holderJWK = try #require(PublicJWK(x963: holderKey.publicKey.x963Representation))
        var options = TestIssuer.Options()
        options.vct = "urn:eudi:pid:1"
        options.disclosureName = "given_name"
        let sdJwt = try TestIssuer().sdJwt(holder: holderJWK, options)
        return StoredCredential(
            id: UUID(),
            issuer: URL(string: "https://issuer.example.com")!,
            issuerDisplayName: "Test Issuer",
            credentialConfigurationId: "eu.europa.ec.eudi.pid_vc_sd_jwt",
            vct: "urn:eudi:pid:1",
            credentialName: "PID",
            claims: ["given_name": "Taro", "family_name": "Yamada"],
            issuedAt: now.addingTimeInterval(-300),
            expiresAt: now.addingTimeInterval(3600),
            keyTag: "dcapi-sdjwt-key",
            confirmationCode: "AAAA-BBBB",
            sdJwt: sdJwt)
    }

    private static func makeMdocCredential(holderKey: P256.Signing.PrivateKey) throws -> StoredCredential {
        let holderJWK = try #require(PublicJWK(x963: holderKey.publicKey.x963Representation))
        let issuerKey = try P256.Signing.PrivateKey(
            rawRepresentation: try #require(Data(base64Encoded: AuthrimPKIFixture.leafScalar)))
        let leafDER = try #require(Data(base64Encoded: AuthrimPKIFixture.leaf))
        let makeItem: (UInt64, String, CBORValue) -> CBORValue = { id, name, val in
            let item: CBORValue = .map([
                (.text("digestID"), .unsigned(id)),
                (.text("random"), .bytes(Data(repeating: 0x22, count: 16))),
                (.text("elementIdentifier"), .text(name)),
                (.text("elementValue"), val),
            ])
            return .tagged(24, .bytes(CBOREncoder.encode(item)))
        }
        let item0 = makeItem(0, "family_name", .text("Yamada"))
        let item1 = makeItem(1, "given_name", .text("Taro"))
        let d0 = Data(SHA256.hash(data: CBOREncoder.encode(item0)))
        let d1 = Data(SHA256.hash(data: CBOREncoder.encode(item1)))
        let mso: CBORValue = .map([
            (.text("version"), .text("1.0")),
            (.text("digestAlgorithm"), .text("SHA-256")),
            (.text("valueDigests"), .map([
                (.text("org.iso.18013.5.1"), .map([(.unsigned(0), .bytes(d0)), (.unsigned(1), .bytes(d1))])),
            ])),
            (.text("deviceKeyInfo"), .map([
                (.text("deviceKey"), .map([
                    (.int(1), .int(2)),
                    (.int(-1), .int(1)),
                    (.int(-2), .bytes(try #require(Base64URL.decode(holderJWK.x)))),
                    (.int(-3), .bytes(try #require(Base64URL.decode(holderJWK.y)))),
                ])),
            ])),
            (.text("docType"), .text("org.iso.18013.5.1.mDL")),
            (.text("validityInfo"), .map([
                (.text("signed"), .tagged(0, .text("2026-11-30T00:00:00Z"))),
                (.text("validFrom"), .tagged(0, .text("2026-11-30T00:00:00Z"))),
                (.text("validUntil"), .tagged(0, .text("2026-12-01T00:00:00Z"))),
            ])),
        ])
        let issuerAuth = try COSE.makeSign1(
            protectedHeaders: [(.int(COSE.headerAlg), .int(COSE.algES256))],
            unprotectedHeaders: [(.int(COSE.headerX5Chain), .array([.bytes(leafDER)]))],
            payload: CBOREncoder.encode(.tagged(24, .bytes(CBOREncoder.encode(mso)))),
            sign: { try issuerKey.signature(for: $0).rawRepresentation })
        let issuerSigned: CBORValue = .map([
            (.text("nameSpaces"), .map([(.text("org.iso.18013.5.1"), .array([item0, item1]))])),
            (.text("issuerAuth"), issuerAuth),
        ])
        return StoredCredential(
            id: UUID(),
            issuer: URL(string: "https://issuer.example.com")!,
            issuerDisplayName: "Test Issuer",
            credentialConfigurationId: "org.iso.18013.5.1.mDL",
            vct: "org.iso.18013.5.1.mDL",
            credentialName: "mDL",
            claims: ["family_name": "Yamada", "given_name": "Taro"],
            issuedAt: now.addingTimeInterval(-300),
            expiresAt: now.addingTimeInterval(3600),
            keyTag: "dcapi-mdoc-key",
            confirmationCode: "CCCC-DDDD",
            sdJwt: Base64URL.encode(CBOREncoder.encode(issuerSigned)),
            credentialFormat: MdocVerifier.formatIdentifier)
    }

    private static func decryptJWE(_ jwe: String, privateKey: P256.KeyAgreement.PrivateKey) throws -> [String: Any] {
        let segs = jwe.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        #expect(segs.count == 5)
        let headerJSON = try #require(Base64URL.decode(segs[0]))
        let header = try #require(try JSONSerialization.jsonObject(with: headerJSON) as? [String: Any])
        let epk = try #require(header["epk"] as? [String: Any])
        let xStr = try #require(epk["x"] as? String)
        let yStr = try #require(epk["y"] as? String)
        let x = try #require(Base64URL.decode(xStr))
        let y = try #require(Base64URL.decode(yStr))
        let peer = try P256.KeyAgreement.PublicKey(x963Representation: Data([0x04]) + x + y)
        let shared = try privateKey.sharedSecretFromKeyAgreement(with: peer)
        let enc = try #require(header["enc"] as? String)
        let keyBits = enc == "A256GCM" ? 256 : 128
        // Concat KDF per RFC 7518 §4.6.2
        func uint32BE(_ value: UInt32) -> Data {
            var v = value.bigEndian
            return Data(bytes: &v, count: 4)
        }
        var kdfInput = Data()
        kdfInput.append(uint32BE(1))
        kdfInput.append(shared.withUnsafeBytes { Data($0) })
        let algBytes = Data(enc.utf8)
        kdfInput.append(uint32BE(UInt32(algBytes.count)))
        kdfInput.append(algBytes)
        kdfInput.append(uint32BE(0)) // apu
        kdfInput.append(uint32BE(0)) // apv
        kdfInput.append(uint32BE(UInt32(keyBits)))
        let cek = SymmetricKey(data: Data(SHA256.hash(data: kdfInput)).prefix(keyBits / 8))
        let iv = try #require(Base64URL.decode(segs[2]))
        let ct = try #require(Base64URL.decode(segs[3]))
        let tag = try #require(Base64URL.decode(segs[4]))
        let box = try AES.GCM.SealedBox(nonce: try AES.GCM.Nonce(data: iv), ciphertext: ct, tag: tag)
        let plaintext = try AES.GCM.open(box, using: cek, authenticating: Data(segs[0].utf8))
        return try #require(try JSONSerialization.jsonObject(with: plaintext) as? [String: Any])
    }

    @Test func unsignedDCAPIPresentsSDJWTWithOriginAudience() throws {
        let holderKey = P256.Signing.PrivateKey()
        let cred = try Self.makeSDJWTCredential(holderKey: holderKey)
        let enc = try Self.makeVerifierEncryptionKey()
        let requestObj: [String: Any] = [
            "response_type": "vp_token",
            "response_mode": "dc_api.jwt",
            "nonce": "nonce-unsigned-12345678",
            "client_id": "invalid_scheme:example",
            "expected_origins": ["https://wrong.example.com"],
            "client_metadata": [
                "jwks": ["keys": [enc.jwk]],
                "encrypted_response_enc_values_supported": ["A128GCM"],
                "vp_formats_supported": ["dc+sd-jwt": ["sd-jwt_alg_values": ["ES256"], "kb-jwt_alg_values": ["ES256"]]],
            ],
            "dcql_query": [
                "credentials": [[
                    "id": "pid",
                    "format": "dc+sd-jwt",
                    "meta": ["vct_values": ["urn:eudi:pid:1"]],
                    "claims": [["path": ["given_name"]]],
                ]],
            ],
        ]
        let reqData = try JSONSerialization.data(withJSONObject: requestObj)
        let client = HAIPDCAPIPresentationClient(
            now: { Self.now },
            sign: { _, msg, _ in try holderKey.signature(for: msg).rawRepresentation })

        let req = try client.preview(
            requestData: reqData,
            exchangeProtocol: .unsignedV1,
            originURL: Self.originURL,
            credentials: [cred])
        #expect(req.origin == Self.canonicalOrigin)
        #expect(req.answers.count == 1)

        let respData = try client.present(req)
        let respJSON = try #require(try JSONSerialization.jsonObject(with: respData) as? [String: Any])
        let jwe = try #require(respJSON["response"] as? String)
        let decrypted = try Self.decryptJWE(jwe, privateKey: enc.priv)
        let vpToken = try #require(decrypted["vp_token"] as? [String: [String]])
        let presented = try #require(vpToken["pid"]?.first)
        let kbJWT = try #require(presented.split(separator: "~").last.map(String.init))
        let kbParts = try #require(JWS.parse(kbJWT))
        #expect(kbParts.payload["aud"] as? String == "origin:\(Self.canonicalOrigin)")
        #expect(kbParts.payload["nonce"] as? String == "nonce-unsigned-12345678")
    }

    @Test func signedDCAPIValidatesCertificateAndExpectedOriginsForMdoc() throws {
        let holderKey = P256.Signing.PrivateKey()
        let cred = try Self.makeMdocCredential(holderKey: holderKey)
        let enc = try Self.makeVerifierEncryptionKey()

        let rootDER = try #require(Data(base64Encoded: AuthrimPKIFixture.root))
        let caDER = try #require(Data(base64Encoded: AuthrimPKIFixture.issuingCA))
        let leafDER = try #require(Data(base64Encoded: AuthrimPKIFixture.leaf))
        let leafKey = try P256.Signing.PrivateKey(
            rawRepresentation: try #require(Data(base64Encoded: AuthrimPKIFixture.leafScalar)))
        let clientID = "x509_hash:" + Base64URL.encode(Data(SHA256.hash(data: leafDER)))

        let claims: [String: Any] = [
            "client_id": clientID,
            "expected_origins": [Self.canonicalOrigin],
            "response_type": "vp_token",
            "response_mode": "dc_api.jwt",
            "nonce": "nonce-signed-mdoc-12345678",
            "client_metadata": [
                "jwks": ["keys": [enc.jwk]],
                "encrypted_response_enc_values_supported": ["A128GCM"],
                "vp_formats_supported": ["mso_mdoc": ["issuerauth_alg_values": [-7], "deviceauth_alg_values": [-7]]],
            ],
            "dcql_query": [
                "credentials": [[
                    "id": "mdl",
                    "format": "mso_mdoc",
                    "meta": ["doctype_value": "org.iso.18013.5.1.mDL"],
                    "claims": [["path": ["org.iso.18013.5.1", "family_name"]]],
                ]],
            ],
        ]
        let header: [String: Any] = [
            "alg": "ES256",
            "typ": "oauth-authz-req+jwt",
            "x5c": [leafDER.base64EncodedString(), caDER.base64EncodedString()],
        ]
        let hB64 = Base64URL.encode(try JSONSerialization.data(withJSONObject: header))
        let pB64 = Base64URL.encode(try JSONSerialization.data(withJSONObject: claims))
        let sig = try leafKey.signature(for: Data("\(hB64).\(pB64)".utf8)).rawRepresentation
        let jwt = "\(hB64).\(pB64).\(Base64URL.encode(sig))"
        let reqData = try JSONSerialization.data(withJSONObject: ["request": jwt])

        let client = HAIPDCAPIPresentationClient(
            roots: [rootDER],
            now: { Self.now },
            sign: { _, msg, _ in try holderKey.signature(for: msg).rawRepresentation })

        // Reject wrong origin
        #expect(throws: WalletError.self) {
            _ = try client.preview(
                requestData: reqData,
                exchangeProtocol: .signedV1,
                originURL: URL(string: "https://evil.example.com")!,
                credentials: [cred])
        }

        // Accept matching origin & verify OpenID4VPDCAPIHandover device signature
        let req = try client.preview(
            requestData: reqData,
            exchangeProtocol: .signedV1,
            originURL: Self.originURL,
            credentials: [cred])
        let respData = try client.present(req)
        let respJSON = try #require(try JSONSerialization.jsonObject(with: respData) as? [String: Any])
        let jweStr = try #require(respJSON["response"] as? String)
        let decrypted = try Self.decryptJWE(jweStr, privateKey: enc.priv)
        let vpToken = try #require(decrypted["vp_token"] as? [String: [String]])
        let deviceRespB64 = try #require(vpToken["mdl"]?.first)
        let deviceRespData = try #require(Base64URL.decode(deviceRespB64))
        let deviceResp = try CBORDecoder.decode(deviceRespData)
        let doc = try #require(deviceResp["documents"]?.arrayValue?.first)
        let deviceSig = try #require(doc["deviceSigned"]?["deviceAuth"]?["deviceSignature"])
        let parsedSig = try COSE.parseSign1(deviceSig)

        // Independently recompute OpenID4VPDCAPIHandover SessionTranscript and verify deviceSignature
        let expectedTranscript = MdocPresentation.dcAPISessionTranscript(
            origin: Self.canonicalOrigin,
            nonce: "nonce-signed-mdoc-12345678",
            encryptionKey: enc.publicJWK)
        let emptyNS = CBORValue.tagged(24, .bytes(CBOREncoder.encode(.map([]))))
        let expectedDeviceAuth = CBOREncoder.encode(.tagged(24, .bytes(CBOREncoder.encode(.array([
            .text("DeviceAuthentication"),
            expectedTranscript,
            .text("org.iso.18013.5.1.mDL"),
            emptyNS,
        ])))))
        #expect(COSE.verifyES256(parsedSig, key: holderKey.publicKey, detachedPayload: expectedDeviceAuth))
    }

    @Test func multisignedDCAPIVerifiesMatchingSignature() throws {
        let holderKey = P256.Signing.PrivateKey()
        let cred = try Self.makeSDJWTCredential(holderKey: holderKey)
        let enc = try Self.makeVerifierEncryptionKey()

        let rootDER = try #require(Data(base64Encoded: AuthrimPKIFixture.root))
        let caDER = try #require(Data(base64Encoded: AuthrimPKIFixture.issuingCA))
        let leafDER = try #require(Data(base64Encoded: AuthrimPKIFixture.leaf))
        let leafKey = try P256.Signing.PrivateKey(
            rawRepresentation: try #require(Data(base64Encoded: AuthrimPKIFixture.leafScalar)))
        let clientID = "x509_hash:" + Base64URL.encode(Data(SHA256.hash(data: leafDER)))

        let claims: [String: Any] = [
            "client_id": clientID,
            "expected_origins": [Self.canonicalOrigin],
            "response_type": "vp_token",
            "response_mode": "dc_api.jwt",
            "nonce": "nonce-multisigned-12345678",
            "client_metadata": [
                "jwks": ["keys": [enc.jwk]],
                "encrypted_response_enc_values_supported": ["A128GCM"],
                "vp_formats_supported": ["dc+sd-jwt": ["sd-jwt_alg_values": ["ES256"], "kb-jwt_alg_values": ["ES256"]]],
            ],
            "dcql_query": [
                "credentials": [[
                    "id": "pid",
                    "format": "dc+sd-jwt",
                    "meta": ["vct_values": ["urn:eudi:pid:1"]],
                    "claims": [["path": ["given_name"]]],
                ]],
            ],
        ]
        let payloadB64 = Base64URL.encode(try JSONSerialization.data(withJSONObject: claims))
        let header: [String: Any] = [
            "alg": "ES256",
            "typ": "oauth-authz-req+jwt",
            "x5c": [leafDER.base64EncodedString(), caDER.base64EncodedString()],
        ]
        let protectedB64 = Base64URL.encode(try JSONSerialization.data(withJSONObject: header))
        let sig = try leafKey.signature(for: Data("\(protectedB64).\(payloadB64)".utf8)).rawRepresentation
        let jwsJSON: [String: Any] = [
            "payload": payloadB64,
            "signatures": [
                [
                    "protected": Base64URL.encode(try JSONSerialization.data(withJSONObject: ["alg": "ES256", "typ": "oauth-authz-req+jwt"])),
                    "signature": Base64URL.encode(Data(repeating: 0, count: 64)),
                ],
                [
                    "protected": protectedB64,
                    "signature": Base64URL.encode(sig),
                ],
            ],
        ]
        let reqData = try JSONSerialization.data(withJSONObject: ["request": jwsJSON])

        let client = HAIPDCAPIPresentationClient(
            roots: [rootDER],
            now: { Self.now },
            sign: { _, msg, _ in try holderKey.signature(for: msg).rawRepresentation })

        let req = try client.preview(
            requestData: reqData,
            exchangeProtocol: .multisignedV1,
            originURL: Self.originURL,
            credentials: [cred])
        #expect(req.answers.count == 1)
        let respData = try client.present(req)
        let respJSON = try #require(try JSONSerialization.jsonObject(with: respData) as? [String: Any])
        let jwe = try #require(respJSON["response"] as? String)
        #expect(jwe.split(separator: ".", omittingEmptySubsequences: false).count == 5)
        let decrypted = try Self.decryptJWE(jwe, privateKey: enc.priv)
        let vpToken = try #require(decrypted["vp_token"] as? [String: [String]])
        #expect(vpToken["pid"]?.first != nil)
    }

    @Test func registrationSyncExtractsAuthorityKeyIdentifier() throws {
        let leafDER = try #require(Data(base64Encoded: AuthrimPKIFixture.leaf))
        let aki = IdentityDocumentRegistrationSync.extractAuthorityKeyIdentifier(from: leafDER)
        #expect(aki != nil && !aki!.isEmpty)
    }
}
