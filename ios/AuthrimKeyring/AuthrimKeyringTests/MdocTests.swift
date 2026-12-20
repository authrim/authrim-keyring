import CryptoKit
import Foundation
import Testing
@testable import AuthrimKeyring

@Suite("ISO 18013-5 mso_mdoc")
struct MdocTests {
    private static let now = Date(timeIntervalSince1970: 1_800_000_000)

    @Test("CBOR round-trips primitives, negative integers, maps, and tags")
    func cborRoundTrip() throws {
        let embedded = CBORValue.tagged(24, .bytes(CBOREncoder.encode(.map([
            (.text("ok"), .bool(true)),
            (.text("count"), .unsigned(42)),
            (.text("nothing"), .null),
        ]))))
        let original = CBORValue.map([
            (.int(1), .int(2)),
            (.int(-1), .int(1)),
            (.int(-7), .bytes(Data([1, 2, 3, 4]))),
            (.text("min64"), .negative(Int64.min)),
            (.text("date"), .tagged(1004, .text("1980-05-23"))),
            (.text("embedded"), embedded),
        ])
        let encoded = CBOREncoder.encode(original)
        let decoded = try CBORDecoder.decode(encoded)
        #expect(decoded[1]?.intValue == 2)
        #expect(decoded[-1]?.intValue == 1)
        #expect(decoded[-7]?.bytesValue == Data([1, 2, 3, 4]))
        #expect(decoded["min64"]?.intValue == Int64.min)
        #expect(decoded["date"]?.unwrappedTag(1004).textValue == "1980-05-23")
        let innerBytes = try #require(decoded["embedded"]?.unwrappedTag(24).bytesValue)
        let inner = try CBORDecoder.decode(innerBytes)
        #expect(inner["ok"] == .bool(true))
        #expect(inner["count"]?.intValue == 42)
        #expect(inner["nothing"] == .null)
    }

    @Test("Verifies issued mso_mdoc and builds selectively-disclosed DeviceResponse")
    func verifyAndPresentMdoc() async throws {
        let pki = try Self.makeMDLConformingChain()
        let rootDER = pki.rootDER
        let leafDER = pki.leafDER
        let leafKey = pki.leafKey
        let holderPrivate = P256.Signing.PrivateKey()
        let holderJWK = try #require(PublicJWK(x963: holderPrivate.publicKey.x963Representation))

        let issuedBase64Url = try Self.makeIssuerSigned(
            docType: "org.iso.18013.5.1.mDL",
            namespace: "org.iso.18013.5.1",
            elements: [
                ("family_name", .text("Dupont")),
                ("given_name", .text("Jean")),
                ("birth_date", .tagged(1004, .text("1980-05-23"))),
                ("document_number", .text("DL-999")),
            ],
            deviceJWK: holderJWK,
            issuerKey: leafKey,
            certChainDER: [leafDER],
            validFrom: Self.now.addingTimeInterval(-60),
            validUntil: Self.now.addingTimeInterval(3600))

        let trustSource = StaticMdocTrustSource(roots: [rootDER])
        let verified = try await MdocVerifier.verify(
            issuedBase64Url,
            issuer: URL(string: "https://issuer.example.com")!,
            expectedDocType: "org.iso.18013.5.1.mDL",
            holderKey: holderJWK,
            trustSource: trustSource,
            requiresX509IssuerTrust: true,
            now: Self.now)

        #expect(verified.claims["family_name"] == "Dupont")
        #expect(verified.claims["given_name"] == "Jean")
        #expect(verified.claims["birth_date"] == "1980-05-23")
        #expect(verified.claims["document_number"] == "DL-999")

        // Wrong holder key is rejected
        let otherHolder = try #require(PublicJWK(x963: P256.Signing.PrivateKey().publicKey.x963Representation))
        await #expect(throws: WalletError.self) {
            _ = try await MdocVerifier.verify(
                issuedBase64Url,
                issuer: URL(string: "https://issuer.example.com")!,
                expectedDocType: "org.iso.18013.5.1.mDL",
                holderKey: otherHolder,
                trustSource: trustSource,
                requiresX509IssuerTrust: true,
                now: Self.now)
        }

        // Selective disclosure via DCQL claims
        let claimsQuery = [
            DCQLClaimQuery(id: "fn", path: [.key("org.iso.18013.5.1"), .key("family_name")], allowedValuesJSON: nil),
            DCQLClaimQuery(id: "gn", path: [.key("org.iso.18013.5.1"), .key("given_name")], allowedValuesJSON: nil),
        ]
        let selection = try #require(MdocPresentation.select(
            from: issuedBase64Url, claims: claimsQuery, claimSets: nil))
        #expect(selection.disclosures.count == 2)
        #expect(selection.sharedClaimLabels.contains("family_name"))
        #expect(!selection.sharedClaimLabels.contains("document_number"))

        // Omitted claims discloses nothing (OID4VP §6.4.1)
        let omittedSelection = try #require(MdocPresentation.select(
            from: issuedBase64Url, claims: nil, claimSets: nil))
        #expect(omittedSelection.disclosures.isEmpty)
        #expect(omittedSelection.sharedClaimLabels.isEmpty)

        // Duplicate claim IDs in claim_sets return nil instead of trapping
        let dupClaims = [
            DCQLClaimQuery(id: "dup", path: [.key("org.iso.18013.5.1"), .key("family_name")], allowedValuesJSON: nil),
            DCQLClaimQuery(id: "dup", path: [.key("org.iso.18013.5.1"), .key("given_name")], allowedValuesJSON: nil),
        ]
        #expect(MdocPresentation.select(from: issuedBase64Url, claims: dupClaims, claimSets: [["dup"]]) == nil)

        // Missing trustSource is rejected even when requiresX509IssuerTrust is false
        await #expect(throws: WalletError.unsupportedIssuerCertificateTrust) {
            _ = try await MdocVerifier.verify(
                issuedBase64Url,
                issuer: URL(string: "https://issuer.example.com")!,
                expectedDocType: "org.iso.18013.5.1.mDL",
                holderKey: holderJWK,
                trustSource: nil,
                requiresX509IssuerTrust: false,
                now: Self.now)
        }

        // Build DeviceResponse and verify deviceSignature over OpenID4VPHandover
        let stored = StoredCredential(
            id: UUID(),
            issuer: URL(string: "https://issuer.example.com")!,
            issuerDisplayName: "Test",
            credentialConfigurationId: "org.iso.18013.5.1.mDL",
            vct: "org.iso.18013.5.1.mDL",
            credentialName: "mDL",
            claims: verified.claims,
            issuedAt: Self.now,
            expiresAt: Self.now.addingTimeInterval(3600),
            keyTag: "test-key",
            confirmationCode: holderJWK.confirmationCode,
            sdJwt: issuedBase64Url,
            credentialFormat: MdocVerifier.formatIdentifier)

        let encKey = try #require(PublicJWK(x963: P256.KeyAgreement.PrivateKey().publicKey.x963Representation))
        let responseURI = URL(string: "https://verifier.example.com/vp/response")!
        let vpToken = try MdocPresentation.buildDeviceResponse(
            credential: stored,
            selectedTokens: selection.disclosures,
            clientID: "x509_hash:abc",
            nonce: "test-nonce-123456",
            encryptionKey: encKey,
            responseURI: responseURI,
            sign: { data in
                try holderPrivate.signature(for: data).rawRepresentation
            })

        let decodedResp = try CBORDecoder.decode(try #require(Base64URL.decode(vpToken)))
        #expect(decodedResp["version"]?.textValue == "1.0")
        let docs = try #require(decodedResp["documents"]?.arrayValue)
        #expect(docs.count == 1)
        let disclosed = try #require(docs[0]["issuerSigned"]?["nameSpaces"]?["org.iso.18013.5.1"]?.arrayValue)
        #expect(disclosed.count == 2)

        // Verify deviceSignature directly
        let deviceSigRaw = try #require(docs[0]["deviceSigned"]?["deviceAuth"]?["deviceSignature"])
        let deviceSig = try COSE.parseSign1(deviceSigRaw)
        let transcript = MdocPresentation.sessionTranscript(
            clientID: "x509_hash:abc",
            nonce: "test-nonce-123456",
            encryptionKey: encKey,
            responseURI: responseURI)
        let emptyNS = CBORValue.tagged(24, .bytes(CBOREncoder.encode(.map([]))))
        let deviceAuthBytes = CBOREncoder.encode(.tagged(24, .bytes(CBOREncoder.encode(.array([
            .text("DeviceAuthentication"),
            transcript,
            .text("org.iso.18013.5.1.mDL"),
            emptyNS,
        ])))))
        #expect(COSE.verifyES256(deviceSig, key: holderPrivate.publicKey, detachedPayload: deviceAuthBytes))
    }

    // MARK: - Helpers

    private static func makeIssuerSigned(
        docType: String,
        namespace: String,
        elements: [(String, CBORValue)],
        deviceJWK: PublicJWK,
        issuerKey: P256.Signing.PrivateKey,
        certChainDER: [Data],
        validFrom: Date,
        validUntil: Date
    ) throws -> String {
        var items: [CBORValue] = []
        var digests: [(CBORValue, CBORValue)] = []
        for (idx, (name, val)) in elements.enumerated() {
            let itemMap: CBORValue = .map([
                (.text("digestID"), .unsigned(UInt64(idx))),
                (.text("random"), .bytes(Data(repeating: UInt8(idx + 1), count: 16))),
                (.text("elementIdentifier"), .text(name)),
                (.text("elementValue"), val),
            ])
            let tagged = CBORValue.tagged(24, .bytes(CBOREncoder.encode(itemMap)))
            items.append(tagged)
            let digest = Data(SHA256.hash(data: CBOREncoder.encode(tagged)))
            digests.append((.unsigned(UInt64(idx)), .bytes(digest)))
        }
        let xBytes = try #require(Base64URL.decode(deviceJWK.x))
        let yBytes = try #require(Base64URL.decode(deviceJWK.y))
        let coseKey: CBORValue = .map([
            (.int(1), .int(2)),
            (.int(-1), .int(1)),
            (.int(-2), .bytes(xBytes)),
            (.int(-3), .bytes(yBytes)),
        ])
        let fmt = ISO8601DateFormatter()
        fmt.formatOptions = [.withInternetDateTime]
        let mso: CBORValue = .map([
            (.text("version"), .text("1.0")),
            (.text("digestAlgorithm"), .text("SHA-256")),
            (.text("valueDigests"), .map([(.text(namespace), .map(digests))])),
            (.text("deviceKeyInfo"), .map([(.text("deviceKey"), coseKey)])),
            (.text("docType"), .text(docType)),
            (.text("validityInfo"), .map([
                (.text("signed"), .tagged(0, .text(fmt.string(from: validFrom)))),
                (.text("validFrom"), .tagged(0, .text(fmt.string(from: validFrom)))),
                (.text("validUntil"), .tagged(0, .text(fmt.string(from: validUntil)))),
            ])),
        ])
        let msoTaggedBytes = CBOREncoder.encode(.tagged(24, .bytes(CBOREncoder.encode(mso))))
        let x5Val: CBORValue = certChainDER.count == 1
            ? .bytes(certChainDER[0])
            : .array(certChainDER.map { .bytes($0) })
        let issuerAuth = try COSE.makeSign1(
            protectedHeaders: [(.int(COSE.headerAlg), .int(COSE.algES256))],
            unprotectedHeaders: [(.int(COSE.headerX5Chain), x5Val)],
            payload: msoTaggedBytes,
            sign: { data in
                try issuerKey.signature(for: data).rawRepresentation
            })
        let issuerSigned: CBORValue = .map([
            (.text("nameSpaces"), .map([(.text(namespace), .array(items))])),
            (.text("issuerAuth"), issuerAuth),
        ])
        return Base64URL.encode(CBOREncoder.encode(issuerSigned))
    }

    @Test func mdocPreservesIntentToRetainThroughClaimSets() throws {
        let caDER = try #require(Data(base64Encoded: AuthrimPKIFixture.issuingCA))
        let leafDER = try #require(Data(base64Encoded: AuthrimPKIFixture.leaf))
        let leafKey = try P256.Signing.PrivateKey(
            rawRepresentation: try #require(Data(base64Encoded: AuthrimPKIFixture.leafScalar)))
        let holderKey = P256.Signing.PrivateKey()
        let holderJWK = try #require(PublicJWK(x963: holderKey.publicKey.x963Representation))
        let ns = "org.iso.18013.5.1"
        let base64url = try Self.makeIssuerSigned(
            docType: "org.iso.18013.5.1.mDL",
            namespace: ns,
            elements: [
                ("family_name", .text("Yamada")),
                ("document_number", .text("DL-999")),
            ],
            deviceJWK: holderJWK,
            issuerKey: leafKey,
            certChainDER: [leafDER, caDER],
            validFrom: Self.now.addingTimeInterval(-60),
            validUntil: Self.now.addingTimeInterval(3600))

        let claims = [
            DCQLClaimQuery(
                id: "c_name",
                path: [.key(ns), .key("family_name")],
                allowedValuesJSON: nil,
                intentToRetain: false),
            DCQLClaimQuery(
                id: "c_docnum",
                path: [.key(ns), .key("document_number")],
                allowedValuesJSON: nil,
                intentToRetain: true),
        ]
        let selection = try #require(MdocPresentation.select(
            from: base64url,
            claims: claims,
            claimSets: [["c_name", "c_docnum"]]))
        #expect(selection.sharedClaimLabels == ["family_name", "document_number"])
        #expect(selection.retainedClaimLabels == Set(["document_number"]))
    }

    @Test func mdocSupportsUnsignedDigestIDAboveInt64MaxAndBoundsDisplayValues() async throws {
        let rootDER = try #require(Data(base64Encoded: AuthrimPKIFixture.root))
        let caDER = try #require(Data(base64Encoded: AuthrimPKIFixture.issuingCA))
        let leafDER = try #require(Data(base64Encoded: AuthrimPKIFixture.leaf))
        let leafKey = try P256.Signing.PrivateKey(
            rawRepresentation: try #require(Data(base64Encoded: AuthrimPKIFixture.leafScalar)))
        let holderKey = P256.Signing.PrivateKey()
        let deviceJWK = try #require(PublicJWK(x963: holderKey.publicKey.x963Representation))
        let ns = "org.iso.18013.5.1"
        let bigDigestID: UInt64 = UInt64(Int64.max) + 42
        let longText = String(repeating: "A", count: 1_000)

        let itemMap: CBORValue = .map([
            (.text("digestID"), .unsigned(bigDigestID)),
            (.text("random"), .bytes(Data(repeating: 0x33, count: 16))),
            (.text("elementIdentifier"), .text("family_name")),
            (.text("elementValue"), .text(longText)),
        ])
        let taggedItem = CBORValue.tagged(24, .bytes(CBOREncoder.encode(itemMap)))
        let digest = Data(SHA256.hash(data: CBOREncoder.encode(taggedItem)))

        let xBytes = try #require(Base64URL.decode(deviceJWK.x))
        let yBytes = try #require(Base64URL.decode(deviceJWK.y))
        let coseKey: CBORValue = .map([
            (.int(1), .int(2)),
            (.int(-1), .int(1)),
            (.int(-2), .bytes(xBytes)),
            (.int(-3), .bytes(yBytes)),
        ])
        let fmt = ISO8601DateFormatter()
        fmt.formatOptions = [.withInternetDateTime]
        let mso: CBORValue = .map([
            (.text("version"), .text("1.0")),
            (.text("digestAlgorithm"), .text("SHA-256")),
            (.text("valueDigests"), .map([(.text(ns), .map([(.unsigned(bigDigestID), .bytes(digest))]))])),
            (.text("deviceKeyInfo"), .map([(.text("deviceKey"), coseKey)])),
            (.text("docType"), .text("eu.europa.ec.eudi.pid.1")),
            (.text("validityInfo"), .map([
                (.text("signed"), .tagged(0, .text(fmt.string(from: Self.now)))),
                (.text("validFrom"), .tagged(0, .text(fmt.string(from: Self.now)))),
                (.text("validUntil"), .tagged(0, .text(fmt.string(from: Self.now.addingTimeInterval(3600))))),
            ])),
        ])
        let issuerAuth = try COSE.makeSign1(
            protectedHeaders: [(.int(COSE.headerAlg), .int(COSE.algES256))],
            unprotectedHeaders: [(.int(COSE.headerX5Chain), .array([.bytes(leafDER), .bytes(caDER)]))],
            payload: CBOREncoder.encode(.tagged(24, .bytes(CBOREncoder.encode(mso)))),
            sign: { try leafKey.signature(for: $0).rawRepresentation })
        let issuerSigned: CBORValue = .map([
            (.text("nameSpaces"), .map([(.text(ns), .array([taggedItem]))])),
            (.text("issuerAuth"), issuerAuth),
        ])
        let encoded = Base64URL.encode(CBOREncoder.encode(issuerSigned))
        let verified = try await MdocVerifier.verify(
            encoded,
            issuer: URL(string: "https://issuer.example.com")!,
            expectedDocType: "eu.europa.ec.eudi.pid.1",
            holderKey: deviceJWK,
            trustSource: StaticMdocTrustSource(roots: [rootDER]),
            requiresX509IssuerTrust: true,
            now: Self.now)
        #expect(verified.claims["family_name"]?.count == SDJWTVerifier.maxClaimValueLength)
    }

    @Test func mdocRejectsUntaggedValidityDate() async throws {
        let rootDER = try #require(Data(base64Encoded: AuthrimPKIFixture.root))
        let caDER = try #require(Data(base64Encoded: AuthrimPKIFixture.issuingCA))
        let leafDER = try #require(Data(base64Encoded: AuthrimPKIFixture.leaf))
        let leafKey = try P256.Signing.PrivateKey(
            rawRepresentation: try #require(Data(base64Encoded: AuthrimPKIFixture.leafScalar)))
        let holderKey = P256.Signing.PrivateKey()
        let deviceJWK = try #require(PublicJWK(x963: holderKey.publicKey.x963Representation))
        let xBytes = try #require(Base64URL.decode(deviceJWK.x))
        let yBytes = try #require(Base64URL.decode(deviceJWK.y))
        let coseKey: CBORValue = .map([
            (.int(1), .int(2)),
            (.int(-1), .int(1)),
            (.int(-2), .bytes(xBytes)),
            (.int(-3), .bytes(yBytes)),
        ])
        let fmt = ISO8601DateFormatter()
        fmt.formatOptions = [.withInternetDateTime]
        let mso: CBORValue = .map([
            (.text("version"), .text("1.0")),
            (.text("digestAlgorithm"), .text("SHA-256")),
            (.text("valueDigests"), .map([
                (.text("org.iso.18013.5.1"), .map([(.unsigned(0), .bytes(Data(repeating: 0xAB, count: 32)))])),
            ])),
            (.text("deviceKeyInfo"), .map([(.text("deviceKey"), coseKey)])),
            (.text("docType"), .text("org.iso.18013.5.1.mDL")),
            (.text("validityInfo"), .map([
                (.text("signed"), .text(fmt.string(from: Self.now))), // Missing mandatory Tag 0
                (.text("validFrom"), .tagged(0, .text(fmt.string(from: Self.now)))),
                (.text("validUntil"), .tagged(0, .text(fmt.string(from: Self.now.addingTimeInterval(3600))))),
            ])),
        ])
        let issuerAuth = try COSE.makeSign1(
            protectedHeaders: [(.int(COSE.headerAlg), .int(COSE.algES256))],
            unprotectedHeaders: [(.int(COSE.headerX5Chain), .array([.bytes(leafDER), .bytes(caDER)]))],
            payload: CBOREncoder.encode(.tagged(24, .bytes(CBOREncoder.encode(mso)))),
            sign: { try leafKey.signature(for: $0).rawRepresentation })
        let encoded = Base64URL.encode(CBOREncoder.encode(.map([(.text("issuerAuth"), issuerAuth)])))
        await #expect(throws: WalletError.self) {
            _ = try await MdocVerifier.verify(
                encoded,
                issuer: URL(string: "https://issuer.example.com")!,
                expectedDocType: "org.iso.18013.5.1.mDL",
                holderKey: deviceJWK,
                trustSource: StaticMdocTrustSource(roots: [rootDER]),
                requiresX509IssuerTrust: true,
                now: Self.now)
        }
    }

    @Test func mdocRejectsIssuerSignedItemMissingRandom() async throws {
        let rootDER = try #require(Data(base64Encoded: AuthrimPKIFixture.root))
        let caDER = try #require(Data(base64Encoded: AuthrimPKIFixture.issuingCA))
        let leafDER = try #require(Data(base64Encoded: AuthrimPKIFixture.leaf))
        let leafKey = try P256.Signing.PrivateKey(
            rawRepresentation: try #require(Data(base64Encoded: AuthrimPKIFixture.leafScalar)))
        let holderKey = P256.Signing.PrivateKey()
        let deviceJWK = try #require(PublicJWK(x963: holderKey.publicKey.x963Representation))
        let ns = "org.iso.18013.5.1"

        // Missing mandatory `random` bstr
        let itemMap: CBORValue = .map([
            (.text("digestID"), .unsigned(0)),
            (.text("elementIdentifier"), .text("family_name")),
            (.text("elementValue"), .text("Yamada")),
        ])
        let taggedItem = CBORValue.tagged(24, .bytes(CBOREncoder.encode(itemMap)))
        let digest = Data(SHA256.hash(data: CBOREncoder.encode(taggedItem)))

        let xBytes = try #require(Base64URL.decode(deviceJWK.x))
        let yBytes = try #require(Base64URL.decode(deviceJWK.y))
        let coseKey: CBORValue = .map([
            (.int(1), .int(2)),
            (.int(-1), .int(1)),
            (.int(-2), .bytes(xBytes)),
            (.int(-3), .bytes(yBytes)),
        ])
        let fmt = ISO8601DateFormatter()
        fmt.formatOptions = [.withInternetDateTime]
        let mso: CBORValue = .map([
            (.text("version"), .text("1.0")),
            (.text("digestAlgorithm"), .text("SHA-256")),
            (.text("valueDigests"), .map([(.text(ns), .map([(.unsigned(0), .bytes(digest))]))])),
            (.text("deviceKeyInfo"), .map([(.text("deviceKey"), coseKey)])),
            (.text("docType"), .text("eu.europa.ec.eudi.pid.1")),
            (.text("validityInfo"), .map([
                (.text("signed"), .tagged(0, .text(fmt.string(from: Self.now)))),
                (.text("validFrom"), .tagged(0, .text(fmt.string(from: Self.now)))),
                (.text("validUntil"), .tagged(0, .text(fmt.string(from: Self.now.addingTimeInterval(3600))))),
            ])),
        ])
        let issuerAuth = try COSE.makeSign1(
            protectedHeaders: [(.int(COSE.headerAlg), .int(COSE.algES256))],
            unprotectedHeaders: [(.int(COSE.headerX5Chain), .array([.bytes(leafDER), .bytes(caDER)]))],
            payload: CBOREncoder.encode(.tagged(24, .bytes(CBOREncoder.encode(mso)))),
            sign: { try leafKey.signature(for: $0).rawRepresentation })
        let issuerSigned: CBORValue = .map([
            (.text("nameSpaces"), .map([(.text(ns), .array([taggedItem]))])),
            (.text("issuerAuth"), issuerAuth),
        ])
        let encoded = Base64URL.encode(CBOREncoder.encode(issuerSigned))
        await #expect(throws: WalletError.self) {
            _ = try await MdocVerifier.verify(
                encoded,
                issuer: URL(string: "https://issuer.example.com")!,
                expectedDocType: "org.iso.18013.5.1.mDL",
                holderKey: deviceJWK,
                trustSource: StaticMdocTrustSource(roots: [rootDER]),
                requiresX509IssuerTrust: true,
                now: Self.now)
        }
    }

    @Test func pictureImageFallsBackFromNonImagePictureToPortraitAndMatchesOnlyPortraitRow() {
        // 1x1 transparent PNG
        let pngBase64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
        let cred = StoredCredential(
            id: UUID(),
            issuer: URL(string: "https://issuer.example.com")!,
            issuerDisplayName: "Issuer",
            credentialConfigurationId: "pid",
            vct: "urn:eudi:pid:1",
            credentialName: "PID",
            claims: [
                "picture": "https://issuer.example.com/avatar.jpg",
                "portrait": "data:image/png;base64," + pngBase64,
            ],
            issuedAt: Date(),
            expiresAt: Date().addingTimeInterval(3600),
            keyTag: "tag",
            confirmationCode: "1234",
            sdJwt: "not-a-jwt",
            secondFactorRegisteredAt: nil,
            credentialDisplay: nil)
        let resolved = cred.pictureImagesByClaimName
        #expect(cred.pictureImage != nil)
        #expect(cred.pictureImage(forRowID: "raw:portrait", label: "portrait", in: resolved, isMetadataDisplayRow: false) != nil)
        #expect(cred.pictureImage(forRowID: "raw:picture", label: "picture", in: resolved, isMetadataDisplayRow: false) == nil)
        // Label alone must never override a different claim's stable ID
        #expect(cred.pictureImage(forRowID: "raw:picture", label: "Portrait", in: resolved, isMetadataDisplayRow: false) == nil)
        // Raw literal claim whose name happens to equal base64url("portrait") must not collide
        let encodedPortrait = Base64URL.encode(Data("portrait".utf8))
        #expect(cred.pictureImage(forRowID: "raw:" + encodedPortrait, label: encodedPortrait, in: resolved, isMetadataDisplayRow: false) == nil)
        #expect(cred.pictureImage(forRowID: "raw:" + encodedPortrait, label: "Portrait", in: resolved, isMetadataDisplayRow: true) != nil)
    }

    @Test func cborRejectsDuplicateMapKeys() {
        // Definite-length map with duplicate key "a": { "a": 1, "a": 2 }
        let dupDefinite = Data([0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02])
        #expect(throws: CBORError.self) {
            _ = try CBORDecoder.decode(dupDefinite)
        }
        // Indefinite-length map with duplicate key "a"
        let dupIndefinite = Data([0xbf, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02, 0xff])
        #expect(throws: CBORError.self) {
            _ = try CBORDecoder.decode(dupIndefinite)
        }
    }

    @Test func statusReferenceReadsMdocMsoStatusList() throws {
        let caDER = try #require(Data(base64Encoded: AuthrimPKIFixture.issuingCA))
        let leafDER = try #require(Data(base64Encoded: AuthrimPKIFixture.leaf))
        let leafKey = try P256.Signing.PrivateKey(
            rawRepresentation: try #require(Data(base64Encoded: AuthrimPKIFixture.leafScalar)))
        let holderKey = P256.Signing.PrivateKey()
        let deviceJWK = try #require(PublicJWK(x963: holderKey.publicKey.x963Representation))
        let xBytes = try #require(Base64URL.decode(deviceJWK.x))
        let yBytes = try #require(Base64URL.decode(deviceJWK.y))
        let coseKey: CBORValue = .map([
            (.int(1), .int(2)),
            (.int(-1), .int(1)),
            (.int(-2), .bytes(xBytes)),
            (.int(-3), .bytes(yBytes)),
        ])
        let fmt = ISO8601DateFormatter()
        fmt.formatOptions = [.withInternetDateTime]
        let mso: CBORValue = .map([
            (.text("version"), .text("1.0")),
            (.text("digestAlgorithm"), .text("SHA-256")),
            (.text("valueDigests"), .map([
                (.text("org.iso.18013.5.1"), .map([(.unsigned(0), .bytes(Data(repeating: 0xAB, count: 32)))])),
            ])),
            (.text("deviceKeyInfo"), .map([(.text("deviceKey"), coseKey)])),
            (.text("docType"), .text("eu.europa.ec.eudi.pid.1")),
            (.text("validityInfo"), .map([
                (.text("signed"), .tagged(0, .text(fmt.string(from: Self.now)))),
                (.text("validFrom"), .tagged(0, .text(fmt.string(from: Self.now)))),
                (.text("validUntil"), .tagged(0, .text(fmt.string(from: Self.now.addingTimeInterval(3600))))),
            ])),
            (.text("status"), .map([
                (.text("status_list"), .map([
                    (.text("idx"), .unsigned(42)),
                    (.text("uri"), .text("https://issuer.example.com/status/1")),
                ])),
            ])),
        ])
        let issuerAuth = try COSE.makeSign1(
            protectedHeaders: [(.int(COSE.headerAlg), .int(COSE.algES256))],
            unprotectedHeaders: [(.int(COSE.headerX5Chain), .array([.bytes(leafDER), .bytes(caDER)]))],
            payload: CBOREncoder.encode(.tagged(24, .bytes(CBOREncoder.encode(mso)))),
            sign: { try leafKey.signature(for: $0).rawRepresentation })
        let encoded = Base64URL.encode(CBOREncoder.encode(.map([(.text("issuerAuth"), issuerAuth)])))
        let cred = StoredCredential(
            id: UUID(),
            issuer: URL(string: "https://issuer.example.com")!,
            issuerDisplayName: "Issuer",
            credentialConfigurationId: "org.iso.18013.5.1.mDL",
            vct: "org.iso.18013.5.1.mDL",
            credentialName: "mDL",
            claims: [:],
            issuedAt: Self.now,
            expiresAt: Self.now.addingTimeInterval(3600),
            keyTag: "tag",
            confirmationCode: "1234",
            sdJwt: encoded,
            secondFactorRegisteredAt: nil,
            credentialDisplay: nil,
            credentialFormat: MdocVerifier.formatIdentifier)
        let ref = try StatusReference.of(cred)
        #expect(ref.index == 42)
        #expect(ref.uri.absoluteString == "https://issuer.example.com/status/1")
    }

    @Test func coseRejectsUnsupportedCriticalHeader() throws {
        let key = P256.Signing.PrivateKey()
        let sign1 = try COSE.makeSign1(
            protectedHeaders: [
                (.int(COSE.headerAlg), .int(COSE.algES256)),
                (.int(2), .array([.int(999)])), // crit listing unknown label 999
            ],
            unprotectedHeaders: [],
            payload: Data("hello".utf8),
            sign: { try key.signature(for: $0).rawRepresentation })
        #expect(throws: CBORError.self) {
            _ = try COSE.parseSign1(sign1)
        }
    }

    @Test func mdocEnforcesMinimum16ByteRandomBoundary() async throws {
        let rootDER = try #require(Data(base64Encoded: AuthrimPKIFixture.root))
        let caDER = try #require(Data(base64Encoded: AuthrimPKIFixture.issuingCA))
        let leafDER = try #require(Data(base64Encoded: AuthrimPKIFixture.leaf))
        let leafKey = try P256.Signing.PrivateKey(
            rawRepresentation: try #require(Data(base64Encoded: AuthrimPKIFixture.leafScalar)))
        let holderKey = P256.Signing.PrivateKey()
        let deviceJWK = try #require(PublicJWK(x963: holderKey.publicKey.x963Representation))
        let ns = "org.iso.18013.5.1"

        func buildWithRandomLength(_ len: Int) throws -> String {
            let itemMap: CBORValue = .map([
                (.text("digestID"), .unsigned(0)),
                (.text("random"), .bytes(Data(repeating: 0x55, count: len))),
                (.text("elementIdentifier"), .text("family_name")),
                (.text("elementValue"), .text("Yamada")),
            ])
            let taggedItem = CBORValue.tagged(24, .bytes(CBOREncoder.encode(itemMap)))
            let digest = Data(SHA256.hash(data: CBOREncoder.encode(taggedItem)))
            let xBytes = try #require(Base64URL.decode(deviceJWK.x))
            let yBytes = try #require(Base64URL.decode(deviceJWK.y))
            let coseKey: CBORValue = .map([
                (.int(1), .int(2)), (.int(-1), .int(1)),
                (.int(-2), .bytes(xBytes)), (.int(-3), .bytes(yBytes)),
            ])
            let fmt = ISO8601DateFormatter()
            fmt.formatOptions = [.withInternetDateTime]
            let mso: CBORValue = .map([
                (.text("version"), .text("1.0")),
                (.text("digestAlgorithm"), .text("SHA-256")),
                (.text("valueDigests"), .map([(.text(ns), .map([(.unsigned(0), .bytes(digest))]))])),
                (.text("deviceKeyInfo"), .map([(.text("deviceKey"), coseKey)])),
                (.text("docType"), .text("org.iso.18013.5.1.mDL")),
                (.text("validityInfo"), .map([
                    (.text("signed"), .tagged(0, .text(fmt.string(from: Self.now)))),
                    (.text("validFrom"), .tagged(0, .text(fmt.string(from: Self.now)))),
                    (.text("validUntil"), .tagged(0, .text(fmt.string(from: Self.now.addingTimeInterval(3600))))),
                ])),
            ])
            let issuerAuth = try COSE.makeSign1(
                protectedHeaders: [(.int(COSE.headerAlg), .int(COSE.algES256))],
                unprotectedHeaders: [(.int(COSE.headerX5Chain), .array([.bytes(leafDER), .bytes(caDER)]))],
                payload: CBOREncoder.encode(.tagged(24, .bytes(CBOREncoder.encode(mso)))),
                sign: { try leafKey.signature(for: $0).rawRepresentation })
            return Base64URL.encode(CBOREncoder.encode(.map([
                (.text("nameSpaces"), .map([(.text(ns), .array([taggedItem]))])),
                (.text("issuerAuth"), issuerAuth),
            ])))
        }

        // 15 bytes -> rejected
        let pki = try Self.makeMDLConformingChain()
        let tooShort = try buildWithRandomLength(15)
        await #expect(throws: WalletError.self) {
            _ = try await MdocVerifier.verify(
                tooShort, issuer: URL(string: "https://issuer.example.com")!,
                expectedDocType: "org.iso.18013.5.1.mDL", holderKey: deviceJWK,
                trustSource: StaticMdocTrustSource(roots: [rootDER]),
                requiresX509IssuerTrust: true, now: Self.now)
        }
        // 16 bytes -> accepted with conforming mDL DS certificate
        let exactMinMdl = try Self.makeIssuerSigned(
            docType: "org.iso.18013.5.1.mDL",
            namespace: "org.iso.18013.5.1",
            elements: [("family_name", .text("Yamada"))],
            deviceJWK: deviceJWK,
            issuerKey: pki.leafKey,
            certChainDER: [pki.leafDER],
            validFrom: Self.now.addingTimeInterval(-60),
            validUntil: Self.now.addingTimeInterval(3600))
        let verified = try await MdocVerifier.verify(
            exactMinMdl, issuer: URL(string: "https://issuer.example.com")!,
            expectedDocType: "org.iso.18013.5.1.mDL", holderKey: deviceJWK,
            trustSource: StaticMdocTrustSource(roots: [pki.rootDER]),
            requiresX509IssuerTrust: true, now: Self.now)
        #expect(verified.claims["family_name"] == "Yamada")
    }

    @Test func mdocMatchesIntegerDCQLValuesFilter() throws {
        let caDER = try #require(Data(base64Encoded: AuthrimPKIFixture.issuingCA))
        let leafDER = try #require(Data(base64Encoded: AuthrimPKIFixture.leaf))
        let leafKey = try P256.Signing.PrivateKey(
            rawRepresentation: try #require(Data(base64Encoded: AuthrimPKIFixture.leafScalar)))
        let holderKey = P256.Signing.PrivateKey()
        let holderJWK = try #require(PublicJWK(x963: holderKey.publicKey.x963Representation))
        let ns = "org.iso.18013.5.1"
        let base64url = try Self.makeIssuerSigned(
            docType: "org.iso.18013.5.1.mDL",
            namespace: ns,
            elements: [("age_in_years", .unsigned(21))],
            deviceJWK: holderJWK,
            issuerKey: leafKey,
            certChainDER: [leafDER, caDER],
            validFrom: Self.now.addingTimeInterval(-60),
            validUntil: Self.now.addingTimeInterval(3600))
        let allowed = try #require(SDJWTSelectiveDisclosure.canonicalScalarJSON(NSNumber(value: 21)))
        let wrong = try #require(SDJWTSelectiveDisclosure.canonicalScalarJSON(NSNumber(value: 18)))
        let matched = MdocPresentation.select(
            from: base64url,
            claims: [DCQLClaimQuery(id: "age", path: [.key(ns), .key("age_in_years")], allowedValuesJSON: [allowed])],
            claimSets: nil)
        #expect(matched?.sharedClaimLabels == ["age_in_years"])
        let unmatched = MdocPresentation.select(
            from: base64url,
            claims: [DCQLClaimQuery(id: "age", path: [.key(ns), .key("age_in_years")], allowedValuesJSON: [wrong])],
            claimSets: nil)
        #expect(unmatched == nil)
    }

    @Test func cosePublicJWKHonorsAlgAndKeyOps() throws {
        let holderKey = P256.Signing.PrivateKey()
        let holderJWK = try #require(PublicJWK(x963: holderKey.publicKey.x963Representation))
        let xBytes = try #require(Base64URL.decode(holderJWK.x))
        let yBytes = try #require(Base64URL.decode(holderJWK.y))
        let baseEntries: [(CBORValue, CBORValue)] = [
            (.int(1), .int(2)),
            (.int(-1), .int(1)),
            (.int(-2), .bytes(xBytes)),
            (.int(-3), .bytes(yBytes)),
        ]

        // Compatible alg (-7) and key_ops ([2] verify) accepted
        #expect(COSE.publicJWK(from: .map(baseEntries + [(.int(3), .int(-7)), (.int(4), .array([.int(2)]))])) != nil)
        // Incompatible alg (-25 ECDH-ES) rejected
        #expect(COSE.publicJWK(from: .map(baseEntries + [(.int(3), .int(-25))])) == nil)
        // Incompatible key_ops ([7] derive key) rejected
        #expect(COSE.publicJWK(from: .map(baseEntries + [(.int(4), .array([.int(7)]))])) == nil)
        // Empty key_ops rejected
        #expect(COSE.publicJWK(from: .map(baseEntries + [(.int(4), .array([]))])) == nil)
    }

    @Test func mdocRejectsEmptyDigestAndNamespaceCollections() async throws {
        let rootDER = try #require(Data(base64Encoded: AuthrimPKIFixture.root))
        let caDER = try #require(Data(base64Encoded: AuthrimPKIFixture.issuingCA))
        let leafDER = try #require(Data(base64Encoded: AuthrimPKIFixture.leaf))
        let leafKey = try P256.Signing.PrivateKey(
            rawRepresentation: try #require(Data(base64Encoded: AuthrimPKIFixture.leafScalar)))
        let holderKey = P256.Signing.PrivateKey()
        let deviceJWK = try #require(PublicJWK(x963: holderKey.publicKey.x963Representation))
        let xBytes = try #require(Base64URL.decode(deviceJWK.x))
        let yBytes = try #require(Base64URL.decode(deviceJWK.y))
        let coseKey: CBORValue = .map([
            (.int(1), .int(2)), (.int(-1), .int(1)), (.int(-2), .bytes(xBytes)), (.int(-3), .bytes(yBytes)),
        ])
        let fmt = ISO8601DateFormatter()
        fmt.formatOptions = [.withInternetDateTime]

        func build(valueDigests: CBORValue, nameSpaces: CBORValue?) throws -> String {
            let mso: CBORValue = .map([
                (.text("version"), .text("1.0")),
                (.text("digestAlgorithm"), .text("SHA-256")),
                (.text("valueDigests"), valueDigests),
                (.text("deviceKeyInfo"), .map([(.text("deviceKey"), coseKey)])),
                (.text("docType"), .text("org.iso.18013.5.1.mDL")),
                (.text("validityInfo"), .map([
                    (.text("signed"), .tagged(0, .text(fmt.string(from: Self.now)))),
                    (.text("validFrom"), .tagged(0, .text(fmt.string(from: Self.now)))),
                    (.text("validUntil"), .tagged(0, .text(fmt.string(from: Self.now.addingTimeInterval(3600))))),
                ])),
            ])
            let issuerAuth = try COSE.makeSign1(
                protectedHeaders: [(.int(COSE.headerAlg), .int(COSE.algES256))],
                unprotectedHeaders: [(.int(COSE.headerX5Chain), .array([.bytes(leafDER), .bytes(caDER)]))],
                payload: CBOREncoder.encode(.tagged(24, .bytes(CBOREncoder.encode(mso)))),
                sign: { try leafKey.signature(for: $0).rawRepresentation })
            var issuerSignedEntries: [(CBORValue, CBORValue)] = [(.text("issuerAuth"), issuerAuth)]
            if let nameSpaces { issuerSignedEntries.insert((.text("nameSpaces"), nameSpaces), at: 0) }
            return Base64URL.encode(CBOREncoder.encode(.map(issuerSignedEntries)))
        }

        let validDigest = Data(repeating: 0xAB, count: 32)
        let validDigests: CBORValue = .map([(.text("org.iso.18013.5.1"), .map([(.unsigned(0), .bytes(validDigest))]))])

        let cases = [
            try build(valueDigests: .map([]), nameSpaces: nil),
            try build(valueDigests: .map([(.text("org.iso.18013.5.1"), .map([]))]), nameSpaces: nil),
            try build(valueDigests: validDigests, nameSpaces: .map([])),
            try build(valueDigests: validDigests, nameSpaces: .map([(.text("org.iso.18013.5.1"), .array([]))])),
        ]
        for encoded in cases {
            await #expect(throws: WalletError.self) {
                _ = try await MdocVerifier.verify(
                    encoded, issuer: URL(string: "https://issuer.example.com")!,
                    expectedDocType: "org.iso.18013.5.1.mDL", holderKey: deviceJWK,
                    trustSource: StaticMdocTrustSource(roots: [rootDER]),
                    requiresX509IssuerTrust: true, now: Self.now)
            }
        }
    }

    @Test func statusListCWTAndMdocJWTFallbackHandleFloatingPointDatesAndOptionalClaims() async throws {
        let rootDER = try #require(Data(base64Encoded: AuthrimPKIFixture.root))
        let caDER = try #require(Data(base64Encoded: AuthrimPKIFixture.issuingCA))
        let leafDER = try #require(Data(base64Encoded: AuthrimPKIFixture.leaf))
        let leafKey = try P256.Signing.PrivateKey(
            rawRepresentation: try #require(Data(base64Encoded: AuthrimPKIFixture.leafScalar)))
        let issuer = URL(string: "https://issuer.example.com")!
        let listURI = URL(string: "https://issuer.example.com/status/1")!
        let compressed = Data([0x78, 0x9C, 0x63, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01]) // zlib([0x00])

        // 1. CWT with floating-point NumericDate iat/nbf/exp
        let nowSec = Self.now.timeIntervalSince1970
        let cwtClaims: CBORValue = .map([
            (.int(2), .text(listURI.absoluteString)),
            (.int(6), .double(nowSec - 10.5)),
            (.int(5), .double(nowSec - 10.5)),
            (.int(4), .double(nowSec + 3600.25)),
            (.int(65533), .map([(.text("bits"), .int(1)), (.text("lst"), .bytes(compressed))])),
        ])
        let cwt = try COSE.makeSign1(
            protectedHeaders: [
                (.int(COSE.headerAlg), .int(COSE.algES256)),
                (.int(16), .text("application/statuslist+cwt")),
            ],
            unprotectedHeaders: [(.int(COSE.headerX5Chain), .array([.bytes(leafDER), .bytes(caDER)]))],
            payload: CBOREncoder.encode(cwtClaims),
            sign: { try leafKey.signature(for: $0).rawRepresentation })
        let verifiedCWT = try await StatusListTokenVerifier.verifyCWT(
            data: CBOREncoder.encode(.tagged(61, .tagged(18, cwt))),
            uri: listURI, issuer: issuer, vct: "org.iso.18013.5.1.mDL",
            trust: StaticMdocTrustSource(roots: [rootDER]), now: Self.now)
        #expect(verifiedCWT.bits == 1)

        // Tag 61 directly wrapping an untagged array (missing COSE_Sign1 tag 18) must be rejected
        await #expect(throws: CredentialStatusUnknownReason.self) {
            _ = try await StatusListTokenVerifier.verifyCWT(
                data: CBOREncoder.encode(.tagged(61, cwt)),
                uri: listURI, issuer: issuer, vct: "org.iso.18013.5.1.mDL",
                trust: StaticMdocTrustSource(roots: [rootDER]), now: Self.now)
        }

        // 2. mdoc JWT fallback without optional iss/exp succeeds with allowOptionalIssAndExp: true
        let jwtHeader: [String: Any] = [
            "alg": "ES256",
            "typ": "statuslist+jwt",
            "x5c": [leafDER.base64EncodedString(), caDER.base64EncodedString()],
        ]
        let jwtPayload: [String: Any] = [
            "sub": listURI.absoluteString,
            "iat": Int(nowSec - 10),
            "status_list": ["bits": 1, "lst": Base64URL.encode(compressed)],
        ]
        let headerB64 = Base64URL.encode(try JSONSerialization.data(withJSONObject: jwtHeader))
        let payloadB64 = Base64URL.encode(try JSONSerialization.data(withJSONObject: jwtPayload))
        let signingInput = "\(headerB64).\(payloadB64)"
        let sig = try leafKey.signature(for: Data(signingInput.utf8)).rawRepresentation
        let jwt = "\(signingInput).\(Base64URL.encode(sig))"

        let verifiedMdocJWT = try await StatusListTokenVerifier.verify(
            token: jwt, uri: listURI, issuer: issuer, vct: "org.iso.18013.5.1.mDL",
            trust: StaticMdocTrustSource(roots: [rootDER]), http: WalletHTTP(), now: Self.now,
            requireCertificateTrust: true, allowOptionalIssAndExp: true)
        #expect(verifiedMdocJWT.bits == 1)

        // Default SD-JWT policy still rejects missing iss/exp
        await #expect(throws: CredentialStatusUnknownReason.self) {
            _ = try await StatusListTokenVerifier.verify(
                token: jwt, uri: listURI, issuer: issuer, vct: "urn:eudi:pid:1",
                trust: StaticMdocTrustSource(roots: [rootDER]), http: WalletHTTP(), now: Self.now)
        }
    }

    @Test func cborRejectsNestedIndefiniteStringChunks() throws {
        // Valid indefinite bstr with definite chunk
        #expect(try CBORDecoder.decode(Data([0x5f, 0x41, 0xaa, 0xff])) == .bytes(Data([0xaa])))
        // Nested indefinite bstr chunk -> rejected (RFC 8949 §3.2.3)
        #expect(throws: CBORError.self) {
            _ = try CBORDecoder.decode(Data([0x5f, 0x5f, 0x41, 0xaa, 0xff, 0xff]))
        }
        // Valid indefinite tstr with definite chunk
        #expect(try CBORDecoder.decode(Data([0x7f, 0x61, 0x61, 0xff])) == .text("a"))
        // Nested indefinite tstr chunk -> rejected (RFC 8949 §3.2.3)
        #expect(throws: CBORError.self) {
            _ = try CBORDecoder.decode(Data([0x7f, 0x7f, 0x61, 0x61, 0xff, 0xff]))
        }
    }

    @Test func mdocDocTypeRequiresExactUTF8Match() async throws {
        let rootDER = try #require(Data(base64Encoded: AuthrimPKIFixture.root))
        let caDER = try #require(Data(base64Encoded: AuthrimPKIFixture.issuingCA))
        let leafDER = try #require(Data(base64Encoded: AuthrimPKIFixture.leaf))
        let leafKey = try P256.Signing.PrivateKey(
            rawRepresentation: try #require(Data(base64Encoded: AuthrimPKIFixture.leafScalar)))
        let holderKey = P256.Signing.PrivateKey()
        let deviceJWK = try #require(PublicJWK(x963: holderKey.publicKey.x963Representation))
        let nfc = "org.example.caf\u{00E9}"
        let nfd = "org.example.cafe\u{0301}"
        #expect(nfc == nfd) // Swift canonical equivalence
        #expect(!nfc.utf8.elementsEqual(nfd.utf8))

        let encoded = try Self.makeIssuerSigned(
            docType: nfd,
            namespace: "org.example.ns",
            elements: [("family_name", .text("Yamada"))],
            deviceJWK: deviceJWK,
            issuerKey: leafKey,
            certChainDER: [leafDER, caDER],
            validFrom: Self.now.addingTimeInterval(-60),
            validUntil: Self.now.addingTimeInterval(3600))
        await #expect(throws: WalletError.self) {
            _ = try await MdocVerifier.verify(
                encoded, issuer: URL(string: "https://issuer.example.com")!,
                expectedDocType: nfc, holderKey: deviceJWK,
                trustSource: StaticMdocTrustSource(roots: [rootDER]),
                requiresX509IssuerTrust: true, now: Self.now)
        }
    }

    @Test func cborAndMdocPresentationCompareTextKeysByteForByte() throws {
        let nfc = "org.example.caf\u{00E9}"
        let nfd = "org.example.cafe\u{0301}"
        #expect(CBORValue.text(nfc) != CBORValue.text(nfd))

        // Distinct NFC & NFD CBOR map keys must NOT be rejected as duplicates
        let mapData = CBOREncoder.encode(.map([(.text(nfc), .int(1)), (.text(nfd), .int(2))]))
        let decoded = try CBORDecoder.decode(mapData)
        #expect(decoded[nfc] == .int(1))
        #expect(decoded[nfd] == .int(2))

        // MdocPresentation.select requires byte-exact namespace and element matching
        let caDER = try #require(Data(base64Encoded: AuthrimPKIFixture.issuingCA))
        let leafDER = try #require(Data(base64Encoded: AuthrimPKIFixture.leaf))
        let leafKey = try P256.Signing.PrivateKey(
            rawRepresentation: try #require(Data(base64Encoded: AuthrimPKIFixture.leafScalar)))
        let holderKey = P256.Signing.PrivateKey()
        let holderJWK = try #require(PublicJWK(x963: holderKey.publicKey.x963Representation))
        let base64url = try Self.makeIssuerSigned(
            docType: "org.iso.18013.5.1.mDL",
            namespace: nfd,
            elements: [(nfd, .text("ok"))],
            deviceJWK: holderJWK,
            issuerKey: leafKey,
            certChainDER: [leafDER, caDER],
            validFrom: Self.now.addingTimeInterval(-60),
            validUntil: Self.now.addingTimeInterval(3600))
        #expect(MdocPresentation.select(
            from: base64url,
            claims: [DCQLClaimQuery(id: "c1", path: [.key(nfc), .key(nfd)], allowedValuesJSON: nil)],
            claimSets: nil) == nil)
        #expect(MdocPresentation.select(
            from: base64url,
            claims: [DCQLClaimQuery(id: "c1", path: [.key(nfd), .key(nfc)], allowedValuesJSON: nil)],
            claimSets: nil) == nil)
        #expect(MdocPresentation.select(
            from: base64url,
            claims: [DCQLClaimQuery(id: "c1", path: [.key(nfd), .key(nfd)], allowedValuesJSON: nil)],
            claimSets: nil) != nil)

        // MdocPresentation.select also compares DCQL values byte-for-byte without Unicode normalization
        let valBase64 = try Self.makeIssuerSigned(
            docType: "org.iso.18013.5.1.mDL",
            namespace: "org.iso.18013.5.1",
            elements: [("family_name", .text(nfd))],
            deviceJWK: holderJWK,
            issuerKey: leafKey,
            certChainDER: [leafDER, caDER],
            validFrom: Self.now.addingTimeInterval(-60),
            validUntil: Self.now.addingTimeInterval(3600))
        let nfcAllowed = try #require(SDJWTSelectiveDisclosure.canonicalScalarJSON(nfc))
        let nfdAllowed = try #require(SDJWTSelectiveDisclosure.canonicalScalarJSON(nfd))
        #expect(MdocPresentation.select(
            from: valBase64,
            claims: [DCQLClaimQuery(id: "c1", path: [.key("org.iso.18013.5.1"), .key("family_name")], allowedValuesJSON: [nfcAllowed])],
            claimSets: nil) == nil)
        #expect(MdocPresentation.select(
            from: valBase64,
            claims: [DCQLClaimQuery(id: "c1", path: [.key("org.iso.18013.5.1"), .key("family_name")], allowedValuesJSON: [nfdAllowed])],
            claimSets: nil) != nil)
        // Empty claim_set alternative must not succeed with zero disclosures
        #expect(MdocPresentation.select(
            from: valBase64,
            claims: [DCQLClaimQuery(id: "c1", path: [.key("org.iso.18013.5.1"), .key("family_name")], allowedValuesJSON: [nfcAllowed])],
            claimSets: [[], ["c1"]]) == nil)
    }

    @Test func mdocFormatsIntegerKeyedCBORMaps() async throws {
        let pki = try Self.makeMDLConformingChain()
        let holderKey = P256.Signing.PrivateKey()
        let deviceJWK = try #require(PublicJWK(x963: holderKey.publicKey.x963Representation))
        let encoded = try Self.makeIssuerSigned(
            docType: "org.iso.18013.5.1.mDL",
            namespace: "org.iso.18013.5.1",
            elements: [("structured", .map([(.int(1), .text("alpha")), (.int(-2), .unsigned(42))]))],
            deviceJWK: deviceJWK,
            issuerKey: pki.leafKey,
            certChainDER: [pki.leafDER],
            validFrom: Self.now.addingTimeInterval(-60),
            validUntil: Self.now.addingTimeInterval(3600))
        let verified = try await MdocVerifier.verify(
            encoded, issuer: URL(string: "https://issuer.example.com")!,
            expectedDocType: "org.iso.18013.5.1.mDL", holderKey: deviceJWK,
            trustSource: StaticMdocTrustSource(roots: [pki.rootDER]),
            requiresX509IssuerTrust: true, now: Self.now)
        #expect(verified.claims["structured"] == "1: alpha, -2: 42")
    }

    @Test func cborMapEqualityAndDuplicateKeyDetectionAreOrderIndependent() throws {
        let mapA: CBORValue = .map([(.int(1), .text("a")), (.int(2), .text("b"))])
        let mapB: CBORValue = .map([(.int(2), .text("b")), (.int(1), .text("a"))])
        #expect(mapA == mapB)
        #expect(mapA.hashValue == mapB.hashValue)

        // Outer map with two map-valued keys that have identical entries in different order:
        // { {1: "a", 2: "b"}: 10, {2: "b", 1: "a"}: 20 } -> must be rejected as duplicate key!
        var raw = Data([0xa2]) // map(2)
        raw.append(Data([0xa2, 0x01, 0x61, 0x61, 0x02, 0x61, 0x62])) // {1: "a", 2: "b"}
        raw.append(0x0a) // 10
        raw.append(Data([0xa2, 0x02, 0x61, 0x62, 0x01, 0x61, 0x61])) // {2: "b", 1: "a"}
        raw.append(0x14) // 20
        #expect(throws: CBORError.self) {
            _ = try CBORDecoder.decode(raw)
        }
    }

    @Test func mdocRejectsValidUntilExceedingDocumentSignerExpiry() async throws {
        let rootDER = try #require(Data(base64Encoded: AuthrimPKIFixture.root))
        let caDER = try #require(Data(base64Encoded: AuthrimPKIFixture.issuingCA))
        let leafDER = try #require(Data(base64Encoded: AuthrimPKIFixture.leaf))
        let leafKey = try P256.Signing.PrivateKey(
            rawRepresentation: try #require(Data(base64Encoded: AuthrimPKIFixture.leafScalar)))
        let holderKey = P256.Signing.PrivateKey()
        let deviceJWK = try #require(PublicJWK(x963: holderKey.publicKey.x963Representation))
        let farFuture = Self.now.addingTimeInterval(10 * 365 * 24 * 3600)
        let encoded = try Self.makeIssuerSigned(
            docType: "org.iso.18013.5.1.mDL",
            namespace: "org.iso.18013.5.1",
            elements: [("family_name", .text("Yamada"))],
            deviceJWK: deviceJWK,
            issuerKey: leafKey,
            certChainDER: [leafDER, caDER],
            validFrom: Self.now.addingTimeInterval(-60),
            validUntil: farFuture)
        await #expect(throws: WalletError.self) {
            _ = try await MdocVerifier.verify(
                encoded, issuer: URL(string: "https://issuer.example.com")!,
                expectedDocType: "org.iso.18013.5.1.mDL", holderKey: deviceJWK,
                trustSource: StaticMdocTrustSource(roots: [rootDER]),
                requiresX509IssuerTrust: true, now: Self.now)
        }
    }

    @Test func mdocDateParserRejectsMalformedRFC3339Timestamps() {
        #expect(MdocVerifier.parseISO8601Date("2027-01-01T00:00:00Z") != nil)
        #expect(MdocVerifier.parseISO8601Date("2027-01-01T00:00:00.123Z") != nil)
        #expect(MdocVerifier.parseISO8601Date("2027-01-01T09:00:00+09:00") != nil)
        // Invalid calendar date (Feb 30), trailing garbage, and trailing newline must be rejected
        #expect(MdocVerifier.parseISO8601Date("2027-02-30T00:00:00Z") == nil)
        #expect(MdocVerifier.parseISO8601Date("2027-01-01T00:00:00Zabc") == nil)
        #expect(MdocVerifier.parseISO8601Date("2027-01-01T00:00:00Z\n") == nil)
        #expect(MdocVerifier.parseISO8601Date("2027-01-01T25:00:00Z") == nil)
    }

    @Test func cborRejectsDuplicateNaNMapKeys() {
        // { NaN (f16 0xf97e00): 1, NaN (f16 0xf97e00): 2 } -> duplicate key
        let dupNaN = Data([0xa2, 0xf9, 0x7e, 0x00, 0x01, 0xf9, 0x7e, 0x00, 0x02])
        #expect(throws: CBORError.self) {
            _ = try CBORDecoder.decode(dupNaN)
        }
    }

    @Test func coseSign1RejectsDuplicateLabelsAcrossHeaderBuckets() throws {
        let protectedBytes = CBOREncoder.encode(.map([
            (.int(COSE.headerAlg), .int(COSE.algES256)),
            (.int(COSE.headerX5Chain), .bytes(Data([0x01]))),
        ]))
        let sign1: CBORValue = .array([
            .bytes(protectedBytes),
            .map([(.int(COSE.headerX5Chain), .bytes(Data([0x02])))]),
            .bytes(Data([0xaa])),
            .bytes(Data(repeating: 0x11, count: 64)),
        ])
        #expect(throws: CBORError.self) {
            _ = try COSE.parseSign1(sign1)
        }
    }

    @Test func cborRejectsUndefinedSimpleValue() {
        #expect(throws: CBORError.self) {
            _ = try CBORDecoder.decode(Data([0xf7]))
        }
    }

    @Test func cosePublicJWKSupportsCompressedEC2HolderKey() throws {
        let holderKey = P256.Signing.PrivateKey()
        let expectedJWK = try #require(PublicJWK(x963: holderKey.publicKey.x963Representation))
        let compressed = holderKey.publicKey.compressedRepresentation
        #expect(compressed.count == 33)
        let yParity = compressed[0] == 0x03
        let xBytes = Data(compressed.dropFirst())
        let compressedCOSEKey: CBORValue = .map([
            (.int(1), .int(2)),
            (.int(-1), .int(1)),
            (.int(-2), .bytes(xBytes)),
            (.int(-3), .bool(yParity)),
        ])
        let decodedJWK = try #require(COSE.publicJWK(from: compressedCOSEKey))
        #expect(decodedJWK.x == expectedJWK.x)
        #expect(decodedJWK.y == expectedJWK.y)
    }

    @Test func cborMapEncoderUsesCoreDeterministicLexicographicOrder() {
        // RFC 8949 §4.2.1: key 24 encodes as [0x18, 0x18], key -1 encodes as [0x20].
        // Core deterministic order sorts 0x18 0x18 BEFORE 0x20 despite being 2 bytes vs 1 byte.
        let encoded = CBOREncoder.encode(.map([(.int(-1), .int(2)), (.int(24), .int(1))]))
        #expect(encoded == Data([0xa2, 0x18, 0x18, 0x01, 0x20, 0x02]))
    }

    @Test func mdocDisplayClaimsMatchExactNamespaceAndIdentifierCounting() async throws {
        // 1. Metadata describes `family_name` in two namespaces (`ns1`, `ns2`), but credential only has `ns1`.
        // Missing `ns2` must NOT fall back to `ns1`'s unqualified value or emit a duplicate row ID.
        let payload1 = try JSONSerialization.data(withJSONObject: ["ns1": ["family_name": "Yamada"]])
        let verified1 = VerifiedCredential(
            issuedAt: Self.now,
            expiresAt: Self.now.addingTimeInterval(3600),
            claims: ["family_name": "Yamada"],
            resolvedPayload: payload1,
            selectivelyDisclosedPaths: [],
            hasUndisclosedClaims: false)
        let sources1 = CredentialDisplayMetadata.claimSources([
            ["path": ["ns2", "family_name"], "display": [["name": "Wrong NS Label", "locale": "en"]]],
            ["path": ["ns1", "family_name"], "display": [["name": "Correct NS Label", "locale": "en"]]],
        ], languages: ["en"])
        let resolved1 = try await CredentialDisplayMetadata.resolve(
            issuerSource: nil, sdJwt: "", vct: "org.example.doc",
            issuerClaimSources: sources1, http: WalletHTTP(), languages: ["en"],
            verified: verified1, skipTypeMetadata: true)
        let rows1 = try #require(resolved1.display?.claimDisplays)
        #expect(rows1.count == 1)
        #expect(rows1[0].label == "Correct NS Label")
        #expect(rows1[0].value == "Yamada")

        // 2. Namespace `ns` contains both `name` and `ns.name` (neither is duplicated across namespaces,
        // so both are unqualified in verified.claims). Metadata for ["ns", "name"] must bind to `name`.
        let payload2 = try JSONSerialization.data(withJSONObject: ["ns": ["name": "Alice", "ns.name": "Qualified"]])
        let verified2 = VerifiedCredential(
            issuedAt: Self.now,
            expiresAt: Self.now.addingTimeInterval(3600),
            claims: ["name": "Alice", "ns.name": "Qualified"],
            resolvedPayload: payload2,
            selectivelyDisclosedPaths: [],
            hasUndisclosedClaims: false)
        let sources2 = CredentialDisplayMetadata.claimSources([
            ["path": ["ns", "name"], "display": [["name": "Plain Name", "locale": "en"]]],
            ["path": ["ns", "ns.name"], "display": [["name": "Dotted Name", "locale": "en"]]],
        ], languages: ["en"])
        let resolved2 = try await CredentialDisplayMetadata.resolve(
            issuerSource: nil, sdJwt: "", vct: "org.example.doc",
            issuerClaimSources: sources2, http: WalletHTTP(), languages: ["en"],
            verified: verified2, skipTypeMetadata: true)
        let rows2 = try #require(resolved2.display?.claimDisplays)
        #expect(rows2.count == 2)
        #expect(rows2.first(where: { $0.label == "Plain Name" })?.value == "Alice")
        #expect(rows2.first(where: { $0.label == "Dotted Name" })?.value == "Qualified")

        // 3. Canonically equivalent NFC vs NFD metadata paths must NOT cross-match.
        let nfc = "org.example.caf\u{00E9}"
        let nfd = "org.example.cafe\u{0301}"
        #expect(nfc == nfd)
        #expect(!nfc.utf8.elementsEqual(nfd.utf8))
        let payload3 = try JSONSerialization.data(withJSONObject: [nfd: [nfd: "Value"]])
        let verified3 = VerifiedCredential(
            issuedAt: Self.now,
            expiresAt: Self.now.addingTimeInterval(3600),
            claims: [nfd: "Value"],
            resolvedPayload: payload3,
            selectivelyDisclosedPaths: [],
            hasUndisclosedClaims: false,
            mdocClaimDisplayKeys: [MdocClaimKey(namespace: nfd, element: nfd): nfd])
        let sources3 = CredentialDisplayMetadata.claimSources([
            ["path": [nfc, nfd], "display": [["name": "Wrong NFC NS", "locale": "en"]]],
            ["path": [nfd, nfc], "display": [["name": "Wrong NFC Elem", "locale": "en"]]],
            ["path": [nfd, nfd], "display": [["name": "Exact NFD Match", "locale": "en"]]],
        ], languages: ["en"])
        let resolved3 = try await CredentialDisplayMetadata.resolve(
            issuerSource: nil, sdJwt: "", vct: "org.example.doc",
            issuerClaimSources: sources3, http: WalletHTTP(), languages: ["en"],
            verified: verified3, skipTypeMetadata: true)
        let rows3 = try #require(resolved3.display?.claimDisplays)
        #expect(rows3.count == 1)
        #expect(rows3[0].label == "Exact NFD Match")
        #expect(rows3[0].value == "Value")

        // 4. Binary portrait claim uses readable placeholder rather than raw base64 data URL text
        let formattedPortrait = MdocVerifier.formatClaimValue(
            elementID: "portrait",
            value: .bytes(Data(repeating: 0xFF, count: 600_000)))
        #expect(formattedPortrait == String(localized: "Image unavailable"))

        // 5. MdocVerifier.verify, CredentialDisplayMetadata.resolve, and MdocPresentation.select
        // all preserve both NFC and NFD elements in the same namespace end-to-end.
        let pki = try Self.makeMDLConformingChain()
        let holderKey = P256.Signing.PrivateKey()
        let holderJWK = try #require(PublicJWK(x963: holderKey.publicKey.x963Representation))
        let dualBase64 = try Self.makeIssuerSigned(
            docType: "org.iso.18013.5.1.mDL",
            namespace: "nsA",
            elements: [(nfc, .text("NFC-val")), (nfd, .text("NFD-val"))],
            deviceJWK: holderJWK,
            issuerKey: pki.leafKey,
            certChainDER: [pki.leafDER],
            validFrom: Self.now.addingTimeInterval(-60),
            validUntil: Self.now.addingTimeInterval(3600))
        let dualVerified = try await MdocVerifier.verify(
            dualBase64, issuer: URL(string: "https://issuer.example.com")!,
            expectedDocType: "org.iso.18013.5.1.mDL", holderKey: holderJWK,
            trustSource: StaticMdocTrustSource(roots: [pki.rootDER]),
            requiresX509IssuerTrust: true, now: Self.now)
        #expect(dualVerified.claims.count == 2)
        let dualSources = CredentialDisplayMetadata.claimSources([
            ["path": ["nsA", nfc], "display": [["name": "NFC Label", "locale": "en"]]],
            ["path": ["nsA", nfd], "display": [["name": "NFD Label", "locale": "en"]]],
        ], languages: ["en"])
        let dualResolved = try await CredentialDisplayMetadata.resolve(
            issuerSource: nil, sdJwt: dualBase64, vct: "org.iso.18013.5.1.mDL",
            issuerClaimSources: dualSources, http: WalletHTTP(), languages: ["en"],
            verified: dualVerified, skipTypeMetadata: true)
        let dualRows = try #require(dualResolved.display?.claimDisplays)
        #expect(dualRows.count == 2)
        #expect(dualRows.first(where: { $0.label == "NFC Label" })?.value == "NFC-val")
        #expect(dualRows.first(where: { $0.label == "NFD Label" })?.value == "NFD-val")
        let dualSelection = try #require(MdocPresentation.select(
            from: dualBase64,
            claims: [
                DCQLClaimQuery(id: "c1", path: [.key("nsA"), .key(nfc)], allowedValuesJSON: nil, intentToRetain: true),
                DCQLClaimQuery(id: "c2", path: [.key("nsA"), .key(nfd)], allowedValuesJSON: nil, intentToRetain: false),
            ],
            claimSets: nil))
        #expect(dualSelection.disclosures.count == 2)
        #expect(dualSelection.sharedClaims.count == 2)
        #expect(Set(dualSelection.sharedClaims.map(\.id)).count == 2)
        #expect(dualSelection.sharedClaims[0].willBeRetained == true)
        #expect(dualSelection.sharedClaims[1].willBeRetained == false)
    }

    @Test func mdocRejectsOrdinaryLeafCertWithoutMdlEKU() async throws {
        // AuthrimPKIFixture.leaf has no mDL Document Signer EKU (1.0.18013.5.1.2) -> must be rejected for mDL.
        let rootDER = try #require(Data(base64Encoded: AuthrimPKIFixture.root))
        let caDER = try #require(Data(base64Encoded: AuthrimPKIFixture.issuingCA))
        let leafDER = try #require(Data(base64Encoded: AuthrimPKIFixture.leaf))
        let leafKey = try P256.Signing.PrivateKey(
            rawRepresentation: try #require(Data(base64Encoded: AuthrimPKIFixture.leafScalar)))
        let holderKey = P256.Signing.PrivateKey()
        let holderJWK = try #require(PublicJWK(x963: holderKey.publicKey.x963Representation))
        let encoded = try Self.makeIssuerSigned(
            docType: "org.iso.18013.5.1.mDL",
            namespace: "org.iso.18013.5.1",
            elements: [("family_name", .text("Yamada"))],
            deviceJWK: holderJWK,
            issuerKey: leafKey,
            certChainDER: [leafDER, caDER],
            validFrom: Self.now.addingTimeInterval(-60),
            validUntil: Self.now.addingTimeInterval(3600))
        await #expect(throws: WalletError.self) {
            _ = try await MdocVerifier.verify(
                encoded, issuer: URL(string: "https://issuer.example.com")!,
                expectedDocType: "org.iso.18013.5.1.mDL", holderKey: holderJWK,
                trustSource: StaticMdocTrustSource(roots: [rootDER]),
                requiresX509IssuerTrust: true, now: Self.now)
        }
    }

    @Test func mdocPresentationDisambiguatesCollidingConsentLabels() throws {
        // Namespaces `a` & `b` both have `name`; namespace `c` has literal `a.name`.
        // Selecting `c`.`a.name` and `a`.`name` must succeed and produce distinct consent labels.
        let pki = try Self.makeMDLConformingChain()
        let makeItem: (UInt64, String, CBORValue) -> CBORValue = { digestID, elemID, val in
            let item: CBORValue = .map([
                (.text("digestID"), .unsigned(digestID)),
                (.text("random"), .bytes(Data(repeating: 0x11, count: 16))),
                (.text("elementIdentifier"), .text(elemID)),
                (.text("elementValue"), val),
            ])
            return .tagged(24, .bytes(CBOREncoder.encode(item)))
        }
        let issuerAuth = try COSE.makeSign1(
            protectedHeaders: [(.int(COSE.headerAlg), .int(COSE.algES256))],
            unprotectedHeaders: [(.int(COSE.headerX5Chain), .array([.bytes(pki.leafDER)]))],
            payload: CBOREncoder.encode(.tagged(24, .bytes(CBOREncoder.encode(.map([]))))),
            sign: { try pki.leafKey.signature(for: $0).rawRepresentation })
        let issuerSigned: CBORValue = .map([
            (.text("nameSpaces"), .map([
                (.text("a"), .array([makeItem(0, "name", .text("Alice"))])),
                (.text("b"), .array([makeItem(0, "name", .text("Bob"))])),
                (.text("c"), .array([makeItem(0, "a.name", .text("Literal"))])),
            ])),
            (.text("issuerAuth"), issuerAuth),
        ])
        let encoded = Base64URL.encode(CBOREncoder.encode(issuerSigned))
        let selection = try #require(MdocPresentation.select(
            from: encoded,
            claims: [
                DCQLClaimQuery(id: "c1", path: [.key("c"), .key("a.name")], allowedValuesJSON: nil, intentToRetain: true),
                DCQLClaimQuery(id: "c2", path: [.key("a"), .key("name")], allowedValuesJSON: nil, intentToRetain: false),
            ],
            claimSets: nil))
        #expect(selection.sharedClaims.count == 2)
        #expect(selection.sharedClaims[0].label == "c / a.name")
        #expect(selection.sharedClaims[0].willBeRetained == true)
        #expect(selection.sharedClaims[1].label == "a / name")
        #expect(selection.sharedClaims[1].willBeRetained == false)
    }

    // MARK: - Conforming ISO 18013-5 mDL PKI Builder

    private static func makeMDLConformingChain() throws -> (rootDER: Data, leafDER: Data, leafKey: P256.Signing.PrivateKey) {
        let rootKey = P256.Signing.PrivateKey()
        let leafKey = P256.Signing.PrivateKey()

        func derLen(_ count: Int) -> Data {
            if count < 0x80 { return Data([UInt8(count)]) }
            if count < 0x100 { return Data([0x81, UInt8(count)]) }
            return Data([0x82, UInt8((count >> 8) & 0xFF), UInt8(count & 0xFF)])
        }
        func der(_ tag: UInt8, _ content: Data) -> Data {
            var out = Data([tag])
            out.append(derLen(content.count))
            out.append(content)
            return out
        }
        func derInt(_ bytes: [UInt8]) -> Data { der(0x02, Data(bytes)) }
        func derOID(_ bytes: [UInt8]) -> Data { der(0x06, Data(bytes)) }
        func derSeq(_ parts: [Data]) -> Data { der(0x30, parts.reduce(Data(), +)) }
        func derSet(_ parts: [Data]) -> Data { der(0x31, parts.reduce(Data(), +)) }
        func derBitString(_ content: Data) -> Data { der(0x03, Data([0x00]) + content) }
        func derName(cn: String) -> Data {
            derSeq([derSet([derSeq([derOID([0x55, 0x04, 0x03]), der(0x0C, Data(cn.utf8))])])])
        }
        func derSPKI(_ pub: P256.Signing.PublicKey) -> Data {
            let alg = derSeq([
                derOID([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]), // id-ecPublicKey
                derOID([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]), // prime256v1
            ])
            return derSeq([alg, derBitString(pub.x963Representation)])
        }
        func derExt(oid: [UInt8], critical: Bool, value: Data) -> Data {
            var parts = [derOID(oid)]
            if critical { parts.append(der(0x01, Data([0xFF]))) }
            parts.append(der(0x04, value))
            return derSeq(parts)
        }
        func signCert(tbs: Data, signer: P256.Signing.PrivateKey) throws -> Data {
            let sigAlg = derSeq([derOID([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])]) // ecdsa-with-SHA256
            let sigDER = try signer.signature(for: tbs).derRepresentation
            return derSeq([tbs, sigAlg, derBitString(sigDER)])
        }

        let sigAlg = derSeq([derOID([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])])
        let validity = derSeq([
            der(0x17, Data("250101000000Z".utf8)),
            der(0x17, Data("300101000000Z".utf8)),
        ])
        let rootName = derName(cn: "Test IACA Root")
        let leafName = derName(cn: "Test mDL DS")

        let rootExts = der(0xA3, derSeq([
            derExt(oid: [0x55, 0x1D, 0x13], critical: true, value: derSeq([der(0x01, Data([0xFF]))])), // BasicConstraints cA=true
            derExt(oid: [0x55, 0x1D, 0x0F], critical: true, value: der(0x03, Data([0x01, 0x06]))), // keyCertSign + cRLSign
        ]))
        let rootTBS = derSeq([
            der(0xA0, derInt([0x02])), // v3
            derInt([0x01]),
            sigAlg,
            rootName,
            validity,
            rootName,
            derSPKI(rootKey.publicKey),
            rootExts,
        ])
        let rootDER = try signCert(tbs: rootTBS, signer: rootKey)

        let leafExts = der(0xA3, derSeq([
            derExt(oid: [0x55, 0x1D, 0x13], critical: true, value: derSeq([])), // BasicConstraints cA=false
            derExt(oid: [0x55, 0x1D, 0x0F], critical: true, value: der(0x03, Data([0x07, 0x80]))), // digitalSignature
            derExt(oid: [0x55, 0x1D, 0x25], critical: false, value: derSeq([derOID([0x28, 0x81, 0x8C, 0x5D, 0x05, 0x01, 0x02])])), // EKU 1.0.18013.5.1.2
        ]))
        let leafTBS = derSeq([
            der(0xA0, derInt([0x02])), // v3
            derInt([0x02]),
            sigAlg,
            rootName,
            validity,
            leafName,
            derSPKI(leafKey.publicKey),
            leafExts,
        ])
        let leafDER = try signCert(tbs: leafTBS, signer: rootKey)
        return (rootDER, leafDER, leafKey)
    }
}

private nonisolated struct StaticMdocTrustSource: IssuerCertificateTrustSource {
    let roots: [Data]
    func supports(issuer: URL, vct: String) -> Bool { true }
    func supportsMdoc(issuer: URL, docType: String) -> Bool { true }
    func trustedRoots(for chainDER: [Data], issuer: URL, vct: String) async throws -> [Data] { roots }
}
