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
        let rootDER = try #require(Data(base64Encoded: AuthrimPKIFixture.root))
        let caDER = try #require(Data(base64Encoded: AuthrimPKIFixture.issuingCA))
        let leafDER = try #require(Data(base64Encoded: AuthrimPKIFixture.leaf))
        let leafKey = try P256.Signing.PrivateKey(
            rawRepresentation: try #require(Data(base64Encoded: AuthrimPKIFixture.leafScalar)))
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
            certChainDER: [leafDER, caDER],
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
        let issuerSigned: CBORValue = .map([
            (.text("nameSpaces"), .map([(.text(ns), .array([taggedItem]))])),
            (.text("issuerAuth"), issuerAuth),
        ])
        let encoded = Base64URL.encode(CBOREncoder.encode(issuerSigned))
        let verified = try await MdocVerifier.verify(
            encoded,
            issuer: URL(string: "https://issuer.example.com")!,
            expectedDocType: "org.iso.18013.5.1.mDL",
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
            (.text("valueDigests"), .map([])),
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
        #expect(cred.pictureImage(forRowID: "raw:portrait", label: "portrait", in: resolved) != nil)
        #expect(cred.pictureImage(forRowID: "raw:picture", label: "picture", in: resolved) == nil)
        // Label alone must never override a different claim's stable ID
        #expect(cred.pictureImage(forRowID: "raw:picture", label: "Portrait", in: resolved) == nil)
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
            (.text("valueDigests"), .map([])),
            (.text("deviceKeyInfo"), .map([(.text("deviceKey"), coseKey)])),
            (.text("docType"), .text("org.iso.18013.5.1.mDL")),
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
        let tooShort = try buildWithRandomLength(15)
        await #expect(throws: WalletError.self) {
            _ = try await MdocVerifier.verify(
                tooShort, issuer: URL(string: "https://issuer.example.com")!,
                expectedDocType: "org.iso.18013.5.1.mDL", holderKey: deviceJWK,
                trustSource: StaticMdocTrustSource(roots: [rootDER]),
                requiresX509IssuerTrust: true, now: Self.now)
        }
        // 16 bytes -> accepted
        let exactMin = try buildWithRandomLength(16)
        let verified = try await MdocVerifier.verify(
            exactMin, issuer: URL(string: "https://issuer.example.com")!,
            expectedDocType: "org.iso.18013.5.1.mDL", holderKey: deviceJWK,
            trustSource: StaticMdocTrustSource(roots: [rootDER]),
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
}

private nonisolated struct StaticMdocTrustSource: IssuerCertificateTrustSource {
    let roots: [Data]
    func supports(issuer: URL, vct: String) -> Bool { true }
    func supportsMdoc(issuer: URL, docType: String) -> Bool { true }
    func trustedRoots(for chainDER: [Data], issuer: URL, vct: String) async throws -> [Data] { roots }
}
