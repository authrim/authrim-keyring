import CryptoKit
import Foundation

/// Selective disclosure and ISO/IEC 18013-5 `DeviceResponse` builder for OpenID4VP 1.0 + HAIP 1.0
/// (`direct_post.jwt` with `OpenID4VPHandover`).
nonisolated enum MdocPresentation {
    /// Pre-decoded `IssuerSigned` metadata and element index reused across multiple DCQL queries
    /// for the same stored mdoc credential during presentation preview.
    struct PreparedMdoc {
        let certificateChainDER: [Data]
        let available: [Data: [(id: String, idUTF8: Data, value: CBORValue)]]
        let elementNamespaceCounts: [Data: Int]
    }

    static func prepare(from base64url: String) -> PreparedMdoc? {
        guard let raw = Base64URL.decode(base64url),
              let issuerSigned = try? CBORDecoder.decode(raw)
        else { return nil }
        let certChainDER: [Data]
        if let issuerAuthRaw = issuerSigned["issuerAuth"],
           let sign1 = try? COSE.parseSign1(issuerAuthRaw) {
            certChainDER = sign1.x5chain
        } else {
            certChainDER = []
        }
        let namespaces: [(CBORValue, CBORValue)]
        if let rawNamespaces = issuerSigned["nameSpaces"] {
            guard let entries = rawNamespaces.mapEntries else { return nil }
            namespaces = entries
        } else {
            namespaces = []
        }

        // Index available elements by UTF-8 bytes of namespace and elementIdentifier for exact matching.
        var available: [Data: [(id: String, idUTF8: Data, value: CBORValue)]] = [:]
        var elementNamespaceCounts: [Data: Int] = [:]

        for (nsKey, itemsVal) in namespaces {
            guard let nsName = nsKey.textValue, let items = itemsVal.arrayValue else { continue }
            var list: [(String, Data, CBORValue)] = []
            for taggedItem in items {
                guard case .tag(24, let box) = taggedItem,
                      let itemBytes = box.value.bytesValue,
                      let item = try? CBORDecoder.decode(itemBytes),
                      let elementID = item["elementIdentifier"]?.textValue,
                      let elementValue = item["elementValue"]
                else { continue }
                let idUTF8 = Data(elementID.utf8)
                list.append((elementID, idUTF8, elementValue))
                elementNamespaceCounts[idUTF8, default: 0] += 1
            }
            available[Data(nsName.utf8)] = list
        }

        return PreparedMdoc(
            certificateChainDER: certChainDER,
            available: available,
            elementNamespaceCounts: elementNamespaceCounts)
    }

    /// Selects matching `(namespace, elementIdentifier)` items from an `mso_mdoc` credential's
    /// `IssuerSigned` CBOR according to a DCQL query's `claims` and `claim_sets`.
    /// Returns an `SDJWTDisclosureSelection` where `disclosures` holds `"<namespace>\0<elementIdentifier>"`
    /// tokens (consumed by `buildDeviceResponse`) and `disclosedClaims` holds human-readable claims for UI review.
    static func select(
        from base64url: String,
        claims: [DCQLClaimQuery]?,
        claimSets: [[String]]?
    ) -> SDJWTDisclosureSelection? {
        guard let prepared = prepare(from: base64url) else { return nil }
        return select(from: prepared, claims: claims, claimSets: claimSets)
    }

    static func select(
        from prepared: PreparedMdoc,
        claims: [DCQLClaimQuery]?,
        claimSets: [[String]]?
    ) -> SDJWTDisclosureSelection? {
        // OID4VP 1.0 §6.4.1: when `claims` is absent, disclose no selectively disclosable claims,
        // unless `claim_sets` was supplied (which requires matching claim IDs and cannot be satisfied).
        guard let claims, !claims.isEmpty else {
            if let claimSets, !claimSets.isEmpty { return nil }
            return SDJWTDisclosureSelection(disclosures: [], sharedClaimLabels: [])
        }
        let available = prepared.available
        let elementNamespaceCounts = prepared.elementNamespaceCounts

        func evaluate(_ subset: [DCQLClaimQuery]) -> SDJWTDisclosureSelection? {
            var tokens: [String] = []
            var keyToIndex: [MdocClaimKey: Int] = [:]
            var entries: [(nsName: String, elementID: String, rowID: String, label: String, willBeRetained: Bool)] = []
            for claim in subset {
                guard claim.path.count == 2,
                      case .key(let nsName) = claim.path[0],
                      case .key(let elementID) = claim.path[1],
                      let entry = available[Data(nsName.utf8)]?.first(where: { $0.idUTF8 == Data(elementID.utf8) })
                else { return nil }
                if let allowed = claim.allowedValuesJSON {
                    guard let canonical = Self.canonicalDCQLScalarJSON(from: entry.value),
                          allowed.contains(where: { $0.utf8.elementsEqual(canonical.utf8) })
                    else { return nil }
                }
                let claimKey = MdocClaimKey(namespace: nsName, element: elementID)
                let retain = claim.intentToRetain == true
                if let idx = keyToIndex[claimKey] {
                    if retain && !entries[idx].willBeRetained {
                        entries[idx].willBeRetained = true
                    }
                } else {
                    let label = (elementNamespaceCounts[entry.idUTF8] ?? 1) > 1
                        ? "\(nsName).\(elementID)"
                        : elementID
                    let token = "\(nsName)\0\(elementID)"
                    let rowID = Base64URL.encode(Data(token.utf8))
                    keyToIndex[claimKey] = entries.count
                    tokens.append(token)
                    entries.append((nsName: nsName, elementID: elementID, rowID: rowID, label: label, willBeRetained: retain))
                }
            }
            // Disambiguate any visible-label collisions across selected rows (e.g. `a`.`name` vs
            // literal `a.name` in namespace `c`, or canonically equivalent NFC vs NFD identifiers
            // in the same namespace) so consent rows are always visually distinguishable.
            var labelCounts: [String: Int] = [:]
            for item in entries {
                labelCounts[item.label, default: 0] += 1
            }
            let pass1Labels = entries.map { item in
                (labelCounts[item.label] ?? 1) > 1
                    ? "\(item.nsName) / \(item.elementID)"
                    : item.label
            }
            var pass1Counts: [String: Int] = [:]
            for label in pass1Labels {
                pass1Counts[label, default: 0] += 1
            }
            var labels: [String] = []
            var rows: [DisclosedClaimRow] = []
            var retainedLabels = Set<String>()
            for (idx, item) in entries.enumerated() {
                let candidate = pass1Labels[idx]
                let displayLabel: String
                if (pass1Counts[candidate] ?? 1) > 1 {
                    let shortHash = Base64URL.encode(
                        Data(SHA256.hash(data: Data("\(item.nsName)\0\(item.elementID)".utf8)).prefix(4)))
                    displayLabel = "\(candidate) (\(shortHash))"
                } else {
                    displayLabel = candidate
                }
                labels.append(displayLabel)
                rows.append(DisclosedClaimRow(
                    id: item.rowID, label: displayLabel, willBeRetained: item.willBeRetained))
                if item.willBeRetained {
                    retainedLabels.insert(displayLabel)
                }
            }
            return SDJWTDisclosureSelection(
                disclosures: tokens,
                sharedClaimLabels: labels,
                retainedClaimLabels: retainedLabels,
                sharedClaims: rows)
        }

        if let claimSets, !claimSets.isEmpty {
            var byID: [String: DCQLClaimQuery] = [:]
            for q in claims {
                guard let id = q.id else { continue }
                guard byID[id] == nil else { return nil }
                byID[id] = q
            }
            for setIDs in claimSets {
                guard !setIDs.isEmpty else { continue }
                let subset = setIDs.compactMap { byID[$0] }
                guard subset.count == setIDs.count else { continue }
                if let result = evaluate(subset) { return result }
            }
            return nil
        }

        return evaluate(claims)
    }

    /// Converts supported scalar CBOR values directly to canonical JSON strings for DCQL `values`
    /// equality without coercing byte strings or arbitrary tags into text.
    private static func canonicalDCQLScalarJSON(from value: CBORValue) -> String? {
        switch value {
        case .text(let s):
            return SDJWTSelectiveDisclosure.canonicalScalarJSON(s)
        case .bool(let b):
            return SDJWTSelectiveDisclosure.canonicalScalarJSON(b)
        case .unsigned(let u):
            return SDJWTSelectiveDisclosure.canonicalScalarJSON(NSNumber(value: u))
        case .negative(let n):
            return SDJWTSelectiveDisclosure.canonicalScalarJSON(NSNumber(value: n))
        case .tag(1004, let box), .tag(0, let box):
            return box.value.textValue.flatMap(SDJWTSelectiveDisclosure.canonicalScalarJSON)
        default:
            return nil
        }
    }

    /// Computes RFC 7638 raw 32-byte SHA-256 JWK thumbprint for a P-256 EC public key.
    static func jwkThumbprintBytes(of jwk: PublicJWK) -> Data {
        let canonical = "{\"crv\":\"\(jwk.crv)\",\"kty\":\"\(jwk.kty)\",\"x\":\"\(jwk.x)\",\"y\":\"\(jwk.y)\"}"
        return Data(SHA256.hash(data: Data(canonical.utf8)))
    }

    /// OpenID4VP 1.0 §B.2.6.1 SessionTranscript with `OpenID4VPHandover`:
    /// `[null, null, ["OpenID4VPHandover", SHA256(CBOR([clientId, nonce, jwkThumbprintBytes, responseUri]))]]`
    static func sessionTranscript(
        clientID: String,
        nonce: String,
        encryptionKey: PublicJWK?,
        responseURI: URL
    ) -> CBORValue {
        let thumbprintItem: CBORValue = encryptionKey.map { .bytes(jwkThumbprintBytes(of: $0)) } ?? .null
        let handoverInfo = CBOREncoder.encode(.array([
            .text(clientID),
            .text(nonce),
            thumbprintItem,
            .text(responseURI.absoluteString),
        ]))
        let infoHash = Data(SHA256.hash(data: handoverInfo))
        let handover: CBORValue = .array([.text("OpenID4VPHandover"), .bytes(infoHash)])
        return .array([.null, .null, handover])
    }

    /// OpenID4VP 1.0 §B.2.6.2 SessionTranscript with `OpenID4VPDCAPIHandover`:
    /// `[null, null, ["OpenID4VPDCAPIHandover", SHA256(CBOR([origin, nonce, jwkThumbprintBytes]))]]`
    /// where `origin` has NO `origin:` prefix (e.g. `https://example.com`).
    static func dcAPISessionTranscript(
        origin: String,
        nonce: String,
        encryptionKey: PublicJWK?
    ) -> CBORValue {
        let thumbprintItem: CBORValue = encryptionKey.map { .bytes(jwkThumbprintBytes(of: $0)) } ?? .null
        let handoverInfo = CBOREncoder.encode(.array([
            .text(origin),
            .text(nonce),
            thumbprintItem,
        ]))
        let infoHash = Data(SHA256.hash(data: handoverInfo))
        let handover: CBORValue = .array([.text("OpenID4VPDCAPIHandover"), .bytes(infoHash)])
        return .array([.null, .null, handover])
    }

    /// Builds a base64url-encoded ISO/IEC 18013-5 `DeviceResponse` bound to `OpenID4VPHandover`.
    static func buildDeviceResponse(
        credential: StoredCredential,
        selectedTokens: [String],
        clientID: String,
        nonce: String,
        encryptionKey: PublicJWK?,
        responseURI: URL,
        sign: (Data) throws -> Data
    ) throws -> String {
        let transcript = sessionTranscript(
            clientID: clientID,
            nonce: nonce,
            encryptionKey: encryptionKey,
            responseURI: responseURI)
        return try buildDeviceResponse(
            credential: credential,
            selectedTokens: selectedTokens,
            sessionTranscript: transcript,
            sign: sign)
    }

    /// Builds a base64url-encoded ISO/IEC 18013-5 `DeviceResponse` bound to `OpenID4VPDCAPIHandover`.
    static func buildDCAPIDeviceResponse(
        credential: StoredCredential,
        selectedTokens: [String],
        origin: String,
        nonce: String,
        encryptionKey: PublicJWK?,
        sign: (Data) throws -> Data
    ) throws -> String {
        let transcript = dcAPISessionTranscript(
            origin: origin,
            nonce: nonce,
            encryptionKey: encryptionKey)
        return try buildDeviceResponse(
            credential: credential,
            selectedTokens: selectedTokens,
            sessionTranscript: transcript,
            sign: sign)
    }

    private static func buildDeviceResponse(
        credential: StoredCredential,
        selectedTokens: [String],
        sessionTranscript transcript: CBORValue,
        sign: (Data) throws -> Data
    ) throws -> String {
        guard let raw = Base64URL.decode(credential.sdJwt),
              let issuerSigned = try? CBORDecoder.decode(raw),
              let issuerAuth = issuerSigned["issuerAuth"]
        else {
            throw WalletError.invalidCredential("The stored mdoc credential could not be decoded.")
        }

        let selectedSet = Set(selectedTokens.map { Data($0.utf8) })
        var filteredNamespaces: [(CBORValue, CBORValue)] = []
        if let namespaces = issuerSigned["nameSpaces"]?.mapEntries {
            for (nsKey, itemsVal) in namespaces {
                guard let nsName = nsKey.textValue, let items = itemsVal.arrayValue else { continue }
                let kept = items.filter { taggedItem in
                    guard case .tag(24, let box) = taggedItem,
                          let itemBytes = box.value.bytesValue,
                          let item = try? CBORDecoder.decode(itemBytes),
                          let elementID = item["elementIdentifier"]?.textValue
                    else { return false }
                    return selectedSet.contains(Data("\(nsName)\0\(elementID)".utf8))
                }
                if !kept.isEmpty {
                    filteredNamespaces.append((.text(nsName), .array(kept)))
                }
            }
        }

        let emptyDeviceNamespaces = CBORValue.tagged(24, .bytes(CBOREncoder.encode(.map([]))))
        let deviceAuthStructure: CBORValue = .array([
            .text("DeviceAuthentication"),
            transcript,
            .text(credential.vct),
            emptyDeviceNamespaces,
        ])
        let deviceAuthBytes = CBOREncoder.encode(.tagged(24, .bytes(CBOREncoder.encode(deviceAuthStructure))))

        let deviceSignature = try COSE.makeSign1(
            protectedHeaders: [(.int(COSE.headerAlg), .int(COSE.algES256))],
            payload: nil,
            detachedPayload: deviceAuthBytes,
            sign: sign)

        var issuerSignedMap: [(CBORValue, CBORValue)] = [
            (.text("issuerAuth"), issuerAuth),
        ]
        if !filteredNamespaces.isEmpty {
            issuerSignedMap.insert((.text("nameSpaces"), .map(filteredNamespaces)), at: 0)
        }

        let document: CBORValue = .map([
            (.text("docType"), .text(credential.vct)),
            (.text("issuerSigned"), .map(issuerSignedMap)),
            (.text("deviceSigned"), .map([
                (.text("nameSpaces"), emptyDeviceNamespaces),
                (.text("deviceAuth"), .map([
                    (.text("deviceSignature"), deviceSignature),
                ])),
            ])),
        ])
        let deviceResponse: CBORValue = .map([
            (.text("version"), .text("1.0")),
            (.text("documents"), .array([document])),
            (.text("status"), .unsigned(0)),
        ])
        return Base64URL.encode(CBOREncoder.encode(deviceResponse))
    }
}
