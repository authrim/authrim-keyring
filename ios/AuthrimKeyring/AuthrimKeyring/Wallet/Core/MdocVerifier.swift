import CryptoKit
import Foundation
import Security

/// Verifies an ISO/IEC 18013-5 `mso_mdoc` (`IssuerSigned` CBOR, base64url-encoded) returned by
/// an OpenID4VCI 1.0 + HAIP 1.0 Credential Endpoint.
nonisolated enum MdocVerifier {
    static let formatIdentifier = "mso_mdoc"
    static let maxClockSkew: TimeInterval = 300

    /// Parses and verifies an issued `IssuerSigned` base64url string.
    @concurrent
    static func verify(
        _ base64url: String,
        issuer: URL,
        expectedDocType: String,
        holderKey: PublicJWK,
        trustSource: (any IssuerCertificateTrustSource)?,
        requiresX509IssuerTrust: Bool,
        now: Date
    ) async throws -> VerifiedCredential {
        guard let rawBytes = Base64URL.decode(base64url), !rawBytes.isEmpty else {
            throw WalletError.invalidCredential("The mdoc credential is not valid base64url.")
        }
        let issuerSigned: CBORValue
        do {
            issuerSigned = try CBORDecoder.decode(rawBytes)
        } catch {
            throw WalletError.invalidCredential("The mdoc credential is not valid CBOR.")
        }

        guard let issuerAuthRaw = issuerSigned["issuerAuth"] else {
            throw WalletError.invalidCredential("The mdoc credential is missing issuerAuth.")
        }
        let issuerAuth: COSE.Sign1
        do {
            issuerAuth = try COSE.parseSign1(issuerAuthRaw)
        } catch {
            throw WalletError.invalidCredential("The mdoc issuerAuth is not a valid COSE_Sign1.")
        }
        guard !issuerAuth.x5chain.isEmpty else {
            throw WalletError.invalidCredential("The mdoc issuerAuth is missing x5chain.")
        }

        // Always require an independently configured certificate trust source for mso_mdoc.
        // ISO/IEC 18013-5 Document Signer certificates are anchored to IACA roots and do not
        // necessarily carry the OID4VCI issuer hostname in subjectAltName.
        guard let trustSource else {
            throw WalletError.unsupportedIssuerCertificateTrust
        }
        guard trustSource.supportsMdoc(issuer: issuer, docType: expectedDocType) else {
            throw WalletError.invalidIssuer("No mdoc certificate trust policy is configured for this issuer.")
        }
        let trustedRoots = try await trustSource.trustedRootsForMdoc(
            for: issuerAuth.x5chain, issuer: issuer, docType: expectedDocType)
        let requireMDLEKU = expectedDocType == "org.iso.18013.5.1.mDL"
        let signingKey = try trustedDocumentSignerKey(
            chainDER: issuerAuth.x5chain, trustedRootDER: trustedRoots,
            requireMDLEKU: requireMDLEKU, now: now)

        guard COSE.verifyES256(issuerAuth, key: signingKey) else {
            throw WalletError.invalidCredential("The mdoc issuerAuth signature is invalid.")
        }

        // Decode MobileSecurityObject (mandatory Tag 24 wrapped inside issuerAuth payload)
        guard let payloadBytes = issuerAuth.payload,
              let msoOuter = try? CBORDecoder.decode(payloadBytes),
              let msoBytes = msoOuter.requiredTag(24)?.bytesValue,
              let mso = try? CBORDecoder.decode(msoBytes)
        else {
            throw WalletError.invalidCredential("The mdoc MobileSecurityObject could not be decoded.")
        }

        guard mso["version"]?.textValue == "1.0" else {
            throw WalletError.invalidCredential("Unsupported mdoc MSO version.")
        }
        guard mso["digestAlgorithm"]?.textValue == "SHA-256" else {
            throw WalletError.invalidCredential("Unsupported mdoc digest algorithm.")
        }
        guard let msoDocType = mso["docType"]?.textValue,
              msoDocType.utf8.elementsEqual(expectedDocType.utf8)
        else {
            throw WalletError.invalidCredential("The mdoc docType does not match the requested credential.")
        }

        // Validity window (ISO/IEC 18013-5 §9.1.2.4 requires Tag 0 tdate for signed, validFrom, validUntil)
        guard let validityInfo = mso["validityInfo"],
              let signedText = validityInfo["signed"]?.requiredTag(0)?.textValue,
              let validFromText = validityInfo["validFrom"]?.requiredTag(0)?.textValue,
              let validUntilText = validityInfo["validUntil"]?.requiredTag(0)?.textValue,
              let signedAt = parseISO8601Date(signedText),
              let validFrom = parseISO8601Date(validFromText),
              let validUntil = parseISO8601Date(validUntilText),
              signedAt <= validFrom,
              validFrom < validUntil
        else {
            throw WalletError.invalidCredential("The mdoc validityInfo is missing or malformed.")
        }
        if let expectedUpdateRaw = validityInfo["expectedUpdate"] {
            guard let expectedUpdateText = expectedUpdateRaw.requiredTag(0)?.textValue,
                  parseISO8601Date(expectedUpdateText) != nil
            else {
                throw WalletError.invalidCredential("The mdoc validityInfo expectedUpdate is malformed.")
            }
        }
        guard validFrom <= now.addingTimeInterval(maxClockSkew) else {
            throw WalletError.invalidCredential("The mdoc credential is not yet valid.")
        }
        guard validUntil > now else {
            throw WalletError.invalidCredential("The mdoc credential has expired.")
        }
        // ISO/IEC 18013-5 §9.3.1: the Document Signer certificate must be valid at MSO signing time
        // and must not expire before the MSO's validUntil boundary.
        _ = try trustedDocumentSignerKey(
            chainDER: issuerAuth.x5chain, trustedRootDER: trustedRoots,
            requireMDLEKU: requireMDLEKU, now: signedAt)
        _ = try trustedDocumentSignerKey(
            chainDER: issuerAuth.x5chain, trustedRootDER: trustedRoots,
            requireMDLEKU: requireMDLEKU, now: validUntil)

        // Holder key binding: MSO deviceKeyInfo.deviceKey must match our Secure Enclave holder key
        guard let deviceKeyRaw = mso["deviceKeyInfo"]?["deviceKey"],
              let deviceJWK = COSE.publicJWK(from: deviceKeyRaw),
              deviceJWK.x == holderKey.x, deviceJWK.y == holderKey.y
        else {
            throw WalletError.invalidCredential("The mdoc credential is not bound to this device's key.")
        }

        // Validate valueDigests structure independently of whether nameSpaces items are supplied.
        // ISO/IEC 18013-5 §9.1.2.4: ValueDigests and DigestIDs require one-or-more entries.
        guard let valueDigests = mso["valueDigests"],
              let valueDigestsEntries = valueDigests.mapEntries,
              !valueDigestsEntries.isEmpty
        else {
            throw WalletError.invalidCredential("The mdoc MSO is missing or has malformed valueDigests.")
        }
        for (nsKey, digestMapVal) in valueDigestsEntries {
            guard nsKey.textValue != nil,
                  let digestEntries = digestMapVal.mapEntries,
                  !digestEntries.isEmpty
            else {
                throw WalletError.invalidCredential("Malformed namespace entry in mdoc MSO valueDigests.")
            }
            for (digestIDKey, digestVal) in digestEntries {
                guard digestIDKey.uint64Value != nil,
                      let digestBytes = digestVal.bytesValue,
                      digestBytes.count == 32
                else {
                    throw WalletError.invalidCredential("Malformed digest entry in mdoc MSO valueDigests.")
                }
            }
        }
        var displayClaims: [String: String] = [:]
        var jsonNamespaces: [String: [String: Any]] = [:]

        var mdocClaimDisplayKeys: [MdocClaimKey: String] = [:]
        var mdocClaimDisplayLabels: [String: String] = [:]
        if let rawNamespaces = issuerSigned["nameSpaces"] {
            // ISO/IEC 18013-5 §8.3.2.1.2.2: nameSpaces is optional, but when present both
            // IssuerNameSpaces and each namespace's IssuerSignedItemBytes list must be non-empty.
            guard let namespaces = rawNamespaces.mapEntries, !namespaces.isEmpty else {
                throw WalletError.invalidCredential("The mdoc nameSpaces structure is malformed.")
            }
            // Pre-scan element identifiers across namespaces using exact UTF-8 bytes so duplicated
            // identifiers are consistently namespace-qualified everywhere (matching MdocPresentation.select).
            var verifiedItems: [(nsName: String, elementID: String, elementValue: CBORValue)] = []
            var elementNamespaceCounts: [Data: Int] = [:]
            var totalItemCount = 0
            for (nsKey, itemsValue) in namespaces {
                guard let nsName = nsKey.textValue,
                      let items = itemsValue.arrayValue,
                      !items.isEmpty
                else {
                    throw WalletError.invalidCredential("The mdoc nameSpaces structure is malformed.")
                }
                totalItemCount += items.count
                guard totalItemCount <= SDJWTVerifier.maxDisplayedClaims else {
                    throw WalletError.invalidCredential("The mdoc credential contains too many claims.")
                }
                guard let nsDigests = valueDigests[nsName] else {
                    throw WalletError.invalidCredential("Missing MSO valueDigests for namespace \(nsName).")
                }
                var nsJson: [String: Any] = [:]
                var seenElementIDs = Set<Data>()
                for taggedItem in items {
                    guard case .tag(24, let box) = taggedItem, let itemBytes = box.value.bytesValue else {
                        throw WalletError.invalidCredential("Each IssuerSignedItem must be Tag 24 bstr.")
                    }
                    guard let item = try? CBORDecoder.decode(itemBytes),
                          let digestID = item["digestID"]?.uint64Value,
                          let random = item["random"]?.bytesValue, random.count >= 16,
                          let elementID = item["elementIdentifier"]?.textValue,
                          let elementValue = item["elementValue"]
                    else {
                        throw WalletError.invalidCredential("Malformed IssuerSignedItem.")
                    }
                    let elemUTF8 = Data(elementID.utf8)
                    guard seenElementIDs.insert(elemUTF8).inserted else {
                        throw WalletError.invalidCredential("Duplicate mdoc element identifier \(nsName).\(elementID).")
                    }
                    guard let expectedDigest = nsDigests[digestID]?.bytesValue else {
                        throw WalletError.invalidCredential("Missing digest for \(nsName).\(elementID).")
                    }
                    let itemWireBytes = box.rawEncodedTagBytes ?? CBOREncoder.encode(taggedItem)
                    let actualDigest = Data(SHA256.hash(data: itemWireBytes))
                    guard actualDigest == expectedDigest else {
                        throw WalletError.invalidCredential("Digest mismatch for \(nsName).\(elementID).")
                    }
                    elementNamespaceCounts[elemUTF8, default: 0] += 1
                    verifiedItems.append((nsName: nsName, elementID: elementID, elementValue: elementValue))
                    nsJson[elementID] = jsonValue(from: elementValue)
                }
                jsonNamespaces[nsName] = nsJson
            }
            var usedStorageKeys = Set<String>()
            for entry in verifiedItems {
                let mdocKey = MdocClaimKey(namespace: entry.nsName, element: entry.elementID)
                let (storageKey, humanLabel) = resolveStorageKey(
                    nsName: entry.nsName,
                    elementID: entry.elementID,
                    elementNamespaceCounts: elementNamespaceCounts,
                    existingKeys: usedStorageKeys)
                guard IssuerMetadata.sanitize(humanLabel) == humanLabel else {
                    throw WalletError.invalidCredential("An mdoc claim has no displayable name.")
                }
                guard displayClaims.count < SDJWTVerifier.maxDisplayedClaims else {
                    throw WalletError.invalidCredential("The mdoc credential has too many claims.")
                }
                guard usedStorageKeys.insert(storageKey).inserted else {
                    throw WalletError.invalidCredential("Colliding mdoc display claim \(storageKey).")
                }
                let formatted = formatClaimValue(elementID: entry.elementID, value: entry.elementValue) ?? "—"
                displayClaims[storageKey] = SDJWTVerifier.displayText(formatted)
                mdocClaimDisplayKeys[mdocKey] = storageKey
                mdocClaimDisplayLabels[storageKey] = humanLabel
            }
        }

        let resolvedPayload = (try? JSONSerialization.data(withJSONObject: jsonNamespaces)) ?? Data("{}".utf8)
        return VerifiedCredential(
            issuedAt: signedAt,
            expiresAt: validUntil,
            claims: displayClaims,
            resolvedPayload: resolvedPayload,
            selectivelyDisclosedPaths: [],
            hasUndisclosedClaims: false,
            mdocClaimDisplayKeys: mdocClaimDisplayKeys,
            mdocClaimDisplayLabels: mdocClaimDisplayLabels)
    }

    // MARK: - X.509 Document Signer Trust

    static func trustedDocumentSignerKey(
        chainDER: [Data], trustedRootDER: [Data], requireMDLEKU: Bool = false, now: Date
    ) throws -> P256.Signing.PublicKey {
        guard (1...8).contains(chainDER.count), !trustedRootDER.isEmpty,
              !chainDER.contains(where: trustedRootDER.contains)
        else {
            throw WalletError.invalidCredential("The mdoc issuer certificate has no independent trust anchor.")
        }
        guard IssuerCertificateNames.satisfiesMdocDocumentSignerProfile(
            chainDER[0], requireMDLEKU: requireMDLEKU)
        else {
            throw WalletError.invalidCredential(
                "The mdoc Document Signer certificate does not satisfy the required certificate profile.")
        }
        let chain = chainDER.compactMap { SecCertificateCreateWithData(nil, $0 as CFData) }
        let roots = trustedRootDER.compactMap { SecCertificateCreateWithData(nil, $0 as CFData) }
        guard chain.count == chainDER.count, roots.count == trustedRootDER.count else {
            throw WalletError.invalidCredential("The mdoc issuer certificate chain is malformed.")
        }
        var trust: SecTrust?
        guard SecTrustCreateWithCertificates(chain as CFArray, SecPolicyCreateBasicX509(), &trust) == errSecSuccess,
              let trust,
              SecTrustSetAnchorCertificates(trust, roots as CFArray) == errSecSuccess,
              SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess,
              SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess,
              SecTrustSetVerifyDate(trust, now as CFDate) == errSecSuccess,
              SecTrustEvaluateWithError(trust, nil),
              let evaluatedChain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
              evaluatedChain.count >= 2
        else {
            throw WalletError.invalidCredential("The mdoc Document Signer certificate is not trusted.")
        }
        let evaluatedDER = Set(evaluatedChain.map { SecCertificateCopyData($0) as Data })
        guard chainDER.allSatisfy({ evaluatedDER.contains($0) }) else {
            throw WalletError.invalidCredential("The mdoc issuer certificate chain contains unused certificates.")
        }
        return try extractLeafPublicKey(from: chainDER[0])
    }

    static func extractLeafPublicKey(from der: Data) throws -> P256.Signing.PublicKey {
        guard let cert = SecCertificateCreateWithData(nil, der as CFData),
              let secKey = SecCertificateCopyKey(cert),
              let point = SecKeyCopyExternalRepresentation(secKey, nil) as Data?,
              let jwk = PublicJWK(x963: point),
              let cryptoKey = jwk.cryptoKey
        else {
            throw WalletError.invalidCredential("The mdoc Document Signer certificate does not carry a P-256 key.")
        }
        return cryptoKey
    }

    /// Extracts the full certificate chain DER from an issued `IssuerSigned` base64url string.
    static func certificateChainDER(from base64url: String) -> [Data] {
        guard let raw = Base64URL.decode(base64url),
              let issuerSigned = try? CBORDecoder.decode(raw),
              let issuerAuthRaw = issuerSigned["issuerAuth"],
              let sign1 = try? COSE.parseSign1(issuerAuthRaw)
        else { return [] }
        return sign1.x5chain
    }

    /// Extracts the leaf certificate DER from an issued `IssuerSigned` base64url string.
    static func leafCertificateDER(from base64url: String) -> Data? {
        certificateChainDER(from: base64url).first
    }

    enum ImagePayload: Sendable {
        case rawBytes(Data)
        case dataURL(String)
    }

    /// Resolves the deterministic, collision-safe storage key in `claims` and human-readable label
    /// for an mdoc `(namespace, elementIdentifier)` pair, shared between `verify` and `imagePayloads`.
    static func resolveStorageKey(
        nsName: String,
        elementID: String,
        elementNamespaceCounts: [Data: Int],
        existingKeys: Set<String>
    ) -> (storageKey: String, humanLabel: String) {
        let elemUTF8 = Data(elementID.utf8)
        let humanLabel = (elementNamespaceCounts[elemUTF8] ?? 1) > 1
            ? "\(nsName).\(elementID)"
            : elementID
        if !existingKeys.contains(humanLabel) {
            return (humanLabel, humanLabel)
        }
        let qualified = "\(nsName).\(elementID)"
        if !existingKeys.contains(qualified) {
            return (qualified, humanLabel)
        }
        let mdocKey = MdocClaimKey(namespace: nsName, element: elementID)
        var digestInput = Data()
        digestInput.append(mdocKey.namespaceUTF8)
        digestInput.append(0)
        digestInput.append(mdocKey.elementUTF8)
        let tag = Base64URL.encode(Data(SHA256.hash(data: digestInput).prefix(6)))
        return ("\(qualified)#\(tag)", humanLabel)
    }

    /// Extracts untruncated binary portrait bytes or image data URLs (`picture` and/or `portrait`)
    /// from an `IssuerSigned` base64url string in a single CBOR decode pass, reusing the verifier's
    /// collision-safe storage key mapping across all claims so unrelated text claims are never overwritten.
    static func imagePayloads(from base64url: String) -> [String: ImagePayload] {
        guard let raw = Base64URL.decode(base64url),
              let issuerSigned = try? CBORDecoder.decode(raw),
              let namespaces = issuerSigned["nameSpaces"]?.mapEntries
        else { return [:] }
        var allItems: [(nsName: String, elementID: String, elementValue: CBORValue)] = []
        var counts: [Data: Int] = [:]
        for (nsKey, itemsValue) in namespaces {
            guard let nsName = nsKey.textValue, let items = itemsValue.arrayValue else { continue }
            for taggedItem in items {
                guard case .tag(24, let box) = taggedItem,
                      let itemBytes = box.value.bytesValue,
                      let item = try? CBORDecoder.decode(itemBytes),
                      let elementID = item["elementIdentifier"]?.textValue,
                      let elementValue = item["elementValue"]
                else { continue }
                counts[Data(elementID.utf8), default: 0] += 1
                allItems.append((nsName: nsName, elementID: elementID, elementValue: elementValue))
            }
        }
        var usedStorageKeys = Set<String>()
        var found: [String: ImagePayload] = [:]
        for item in allItems {
            let (storageKey, _) = resolveStorageKey(
                nsName: item.nsName,
                elementID: item.elementID,
                elementNamespaceCounts: counts,
                existingKeys: usedStorageKeys)
            usedStorageKeys.insert(storageKey)
            guard item.elementID == "portrait" || item.elementID == "picture" else { continue }
            if case .bytes(let data) = item.elementValue {
                found[storageKey] = .rawBytes(data)
            } else if let text = item.elementValue.textValue {
                found[storageKey] = .dataURL(text)
            }
        }
        return found
    }

    // MARK: - Formatting Helpers

    static func formatClaimValue(elementID: String, value: CBORValue) -> String? {
        switch value {
        case .text(let s): return s
        case .unsigned(let u): return String(u)
        case .negative(let n): return String(n)
        case .bool(let b): return b ? "true" : "false"
        case .double(let d): return String(d)
        case .tag(1004, let box), .tag(0, let box):
            return box.value.textValue
        case .tag(_, let box):
            return formatClaimValue(elementID: elementID, value: box.value)
        case .bytes(let data):
            if elementID == "portrait" || elementID == "picture" {
                return String(localized: "Image unavailable")
            }
            if elementID == "signature_usual_mark" {
                return String(localized: "Signature image")
            }
            return Base64URL.encode(data)
        case .array(let items):
            let parts = items.compactMap { formatClaimValue(elementID: elementID, value: $0) }
            return parts.isEmpty ? nil : parts.joined(separator: ", ")
        case .map(let entries):
            let parts = entries.compactMap { k, v -> String? in
                guard let ks = formatClaimValue(elementID: "", value: k),
                      let vs = formatClaimValue(elementID: ks, value: v)
                else { return nil }
                return "\(ks): \(vs)"
            }
            return parts.isEmpty ? nil : parts.joined(separator: ", ")
        case .null:
            return nil
        }
    }

    static func jsonValue(from value: CBORValue) -> Any {
        switch value {
        case .text(let s): return s
        case .unsigned(let u): return NSNumber(value: u)
        case .negative(let n): return NSNumber(value: n)
        case .bool(let b): return b
        case .double(let d): return d
        case .bytes(let data): return Base64URL.encode(data)
        case .tag(_, let box): return jsonValue(from: box.value)
        case .array(let items): return items.map(jsonValue)
        case .map(let entries):
            var dict: [String: Any] = [:]
            for (k, v) in entries {
                if let ks = k.textValue { dict[ks] = jsonValue(from: v) }
            }
            return dict
        case .null: return NSNull()
        }
    }

    static func parseISO8601Date(_ text: String) -> Date? {
        // Strict RFC 3339 date-time: YYYY-MM-DD(T|t)HH:MM:SS(.frac)?(Z|z|[+-]HH:MM)
        let pattern = #"\A(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(?:([Zz])|([+-])(\d{2}):(\d{2}))\z"#
        let fullRange = NSRange(text.startIndex..., in: text)
        guard let regex = try? NSRegularExpression(pattern: pattern),
              let match = regex.firstMatch(in: text, range: fullRange),
              match.range == fullRange
        else { return nil }

        func capture(_ idx: Int) -> String? {
            let range = match.range(at: idx)
            guard range.location != NSNotFound, let swiftRange = Range(range, in: text) else { return nil }
            return String(text[swiftRange])
        }

        guard let yearStr = capture(1), let year = Int(yearStr), year >= 1,
              let monthStr = capture(2), let month = Int(monthStr), (1...12).contains(month),
              let dayStr = capture(3), let day = Int(dayStr), (1...31).contains(day),
              let hourStr = capture(4), let hour = Int(hourStr), (0...23).contains(hour),
              let minuteStr = capture(5), let minute = Int(minuteStr), (0...59).contains(minute),
              let secondStr = capture(6), let second = Int(secondStr), (0...59).contains(second)
        else { return nil }

        var tzOffsetSeconds = 0
        if capture(8) == nil {
            guard let sign = capture(9),
                  let tzHourStr = capture(10), let tzHour = Int(tzHourStr), (0...23).contains(tzHour),
                  let tzMinStr = capture(11), let tzMin = Int(tzMinStr), (0...59).contains(tzMin)
            else { return nil }
            let magnitude = tzHour * 3600 + tzMin * 60
            tzOffsetSeconds = sign == "+" ? magnitude : -magnitude
        }

        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0)!
        var comps = DateComponents()
        comps.calendar = calendar
        comps.timeZone = calendar.timeZone
        comps.year = year
        comps.month = month
        comps.day = day
        comps.hour = hour
        comps.minute = minute
        comps.second = second
        guard comps.isValidDate(in: calendar),
              let baseDate = calendar.date(from: comps)
        else { return nil }
        let check = calendar.dateComponents([.year, .month, .day, .hour, .minute, .second], from: baseDate)
        guard check.year == year, check.month == month, check.day == day,
              check.hour == hour, check.minute == minute, check.second == second
        else { return nil }

        var fractionalSeconds: TimeInterval = 0
        if let fracStr = capture(7) {
            let trimmed = String(fracStr.prefix(9))
            if let fracVal = Double("0." + trimmed), fracVal.isFinite {
                fractionalSeconds = fracVal
            } else {
                return nil
            }
        }
        return baseDate.addingTimeInterval(fractionalSeconds - TimeInterval(tzOffsetSeconds))
    }
}
