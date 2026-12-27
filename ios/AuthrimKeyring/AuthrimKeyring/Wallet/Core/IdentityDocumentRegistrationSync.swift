import Foundation
#if canImport(IdentityDocumentServices)
import IdentityDocumentServices
#endif

/// Synchronizes Keyring's stored credentials (`mso_mdoc` and `dc+sd-jwt`) with iOS's
/// `IdentityDocumentProviderRegistrationStore` so Safari / Digital Credentials API (`dc_api.jwt`)
/// can discover and route OpenID4VP requests to `KeyringDocumentProvider`.
nonisolated enum IdentityDocumentRegistrationSync {
    static func sync(_ credentials: [StoredCredential], now: Date = .now) async {
        #if canImport(IdentityDocumentServices)
        guard #available(iOS 26.0, *) else { return }
        let store = IdentityDocumentProviderRegistrationStore()
        let status = await store.status
        guard status == .authorized || status == .notDetermined else { return }

        let active = credentials.filter { credential in
            if let expiry = credential.expiresAt, expiry <= now { return false }
            if credential.statusCheck?.value.blocksUse == true { return false }
            return !credential.vct.isEmpty
        }

        if let existing = try? await store.registrations {
            for registration in existing {
                try? await store.removeRegistration(forDocumentIdentifier: registration.documentIdentifier)
            }
        }

        for credential in active {
            let issuerAKIs = authorityKeyIdentifiers(for: credential)
            if credential.isMdoc {
                let registration: MobileDocumentRegistration
                if #available(iOS 27.0, *) {
                    registration = MobileDocumentRegistration(
                        mobileDocumentType: credential.vct,
                        supportedIssuerKeyIdentifiers: issuerAKIs,
                        supportedAuthorityKeyIdentifiers: [],
                        documentIdentifier: credential.id.uuidString,
                        invalidationDate: credential.expiresAt)
                } else {
                    registration = MobileDocumentRegistration(
                        mobileDocumentType: credential.vct,
                        supportedAuthorityKeyIdentifiers: [],
                        documentIdentifier: credential.id.uuidString,
                        invalidationDate: credential.expiresAt)
                }
                try? await store.addRegistration(registration)
            } else if #available(iOS 27.3, *) {
                let registration = VerifiableCredentialRegistration(
                    verifiableCredentialTypes: [credential.vct],
                    supportedIssuerKeyIdentifiers: issuerAKIs,
                    supportedAuthorityKeyIdentifiers: [],
                    documentIdentifier: credential.id.uuidString,
                    invalidationDate: credential.expiresAt)
                try? await store.addRegistration(registration)
            }
        }
        #endif
    }

    /// Extracts Authority Key Identifier (OID 2.5.29.35 `keyIdentifier`) from the leaf signing
    /// certificate of an mdoc (`x5chain`) or SD-JWT VC (`x5c`), if present.
    static func authorityKeyIdentifiers(for credential: StoredCredential) -> [Data] {
        let leafDER: Data?
        if credential.isMdoc {
            leafDER = mdocLeafCertificateDER(from: credential.sdJwt)
        } else {
            leafDER = sdJwtLeafCertificateDER(from: credential.sdJwt)
        }
        guard let leafDER, let aki = extractAuthorityKeyIdentifier(from: leafDER) else {
            return []
        }
        return [aki]
    }

    private static func sdJwtLeafCertificateDER(from sdJwt: String) -> Data? {
        guard let first = sdJwt.split(separator: "~", maxSplits: 1, omittingEmptySubsequences: false).first,
              let parts = JWS.parse(String(first)),
              let x5c = parts.header["x5c"] as? [String],
              let firstB64 = x5c.first
        else { return nil }
        return Data(base64Encoded: firstB64)
    }

    private static func mdocLeafCertificateDER(from base64url: String) -> Data? {
        guard let raw = Base64URL.decode(base64url),
              let issuerSigned = try? CBORDecoder.decode(raw),
              let issuerAuth = issuerSigned["issuerAuth"],
              let parsed = try? COSE.parseSign1(issuerAuth),
              let first = parsed.x5chain.first
        else { return nil }
        return first
    }

    /// Minimal DER parser for X.509 AuthorityKeyIdentifier extension (OID `2.5.29.35`, `[0]` keyIdentifier).
    static func extractAuthorityKeyIdentifier(from certDER: Data) -> Data? {
        let bytes = [UInt8](certDER)
        // Look for OID 2.5.29.35: 06 03 55 1D 23
        let akiOID: [UInt8] = [0x06, 0x03, 0x55, 0x1D, 0x23]
        guard let oidRange = bytes.firstRange(of: akiOID) else { return nil }
        var idx = oidRange.upperBound
        // Optional critical BOOLEAN (01 01 FF)
        if idx + 2 < bytes.count, bytes[idx] == 0x01, bytes[idx + 1] == 0x01 {
            idx += 3
        }
        // extnValue OCTET STRING (0x04)
        guard idx < bytes.count, bytes[idx] == 0x04 else { return nil }
        idx += 1
        guard let (extLen, next1) = readDERLength(bytes, at: idx), next1 + extLen <= bytes.count else { return nil }
        let extSlice = Array(bytes[next1..<(next1 + extLen)])
        // AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] IMPLICIT OCTET STRING OPTIONAL, ... }
        guard extSlice.count >= 2, extSlice[0] == 0x30 else { return nil }
        guard let (seqLen, next2) = readDERLength(extSlice, at: 1), next2 + seqLen <= extSlice.count else { return nil }
        var inner = next2
        let end = next2 + seqLen
        while inner < end {
            let tag = extSlice[inner]
            inner += 1
            guard let (len, valStart) = readDERLength(extSlice, at: inner), valStart + len <= end else { return nil }
            if tag == 0x80 && len > 0 {
                return Data(extSlice[valStart..<(valStart + len)])
            }
            inner = valStart + len
        }
        return nil
    }

    private static func readDERLength(_ bytes: [UInt8], at index: Int) -> (Int, Int)? {
        guard index < bytes.count else { return nil }
        let first = bytes[index]
        if first < 0x80 { return (Int(first), index + 1) }
        let count = Int(first & 0x7F)
        guard count > 0, count <= 4, index + 1 + count <= bytes.count else { return nil }
        var len = 0
        for i in 0..<count {
            len = (len << 8) | Int(bytes[index + 1 + i])
        }
        return (len, index + 1 + count)
    }
}
