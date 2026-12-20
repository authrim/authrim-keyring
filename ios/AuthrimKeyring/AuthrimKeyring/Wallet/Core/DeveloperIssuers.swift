import CryptoKit
import Foundation
import Security
import os

/// A credential issuer the user added in Settings > Developer, with the root its certificates end at.
///
/// It lets a developer try Keyring against their own Authrim deployment without rebuilding the app.
/// The root is the user's own choice, so it is trusted for this one issuer only: for certificates
/// that name the issuer's host (its credentials and its sign-in requests) and for nothing else.
nonisolated struct DeveloperIssuer: Codable, Identifiable, Sendable, Hashable {
    let id: UUID
    /// The Credential Issuer identifier, an exact https origin as the build's own list writes it.
    let issuer: String
    /// DER of the self-issued root.
    let rootDER: Data
    let addedAt: Date

    var issuerURL: URL? { URL(string: issuer) }
    var fingerprint: String { DeveloperCertificate.fingerprint(rootDER) }
}

nonisolated enum DeveloperIssuerProblem: Error, Equatable {
    case invalidIssuer
    case builtInIssuer
    case duplicateIssuer
    case sameHostAsAnotherIssuer
    case tooMany
    case notACertificate
    case notSelfIssued
    case notACertificateAuthority
    case notValidNow
    case unsupportedKey
}

nonisolated enum DeveloperIssuerRules {
    static let limit = 8

    /// The identifier as typed: https, a public host in lowercase, no port, no query, no fragment,
    /// and either no path (origin-only, e.g. an Authrim deployment) or a normalized path (e.g. an
    /// OIDF Conformance Suite issuer such as `https://www.certification.openid.net/test/a/<alias>/`).
    /// Origin-only entries also answer host-scoped sign-in requests; path-bearing entries are scoped
    /// strictly to exact issuer URL matches.
    static func issuer(_ text: String) throws -> String {
        let entry = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let parsed = URL(string: entry),
              let components = URLComponents(url: parsed, resolvingAgainstBaseURL: false),
              (try? WalletHTTP.requireHTTPS(parsed, "The issuer")) != nil,
              parsed.absoluteString == entry, components.query == nil, components.fragment == nil,
              components.port == nil, components.user == nil, components.password == nil,
              let host = components.host, host == host.lowercased(),
              entry.hasPrefix("https://" + host),
              entry != "https://" + host + "/",
              (try? IssuerMetadata.issuerURL(entry)) != nil
        else { throw DeveloperIssuerProblem.invalidIssuer }
        return entry
    }

    /// Checks a new entry against what is already there.
    static func check(issuer: String, existing: [DeveloperIssuer], builtIn: Set<String>) throws {
        guard !builtIn.contains(issuer) else { throw DeveloperIssuerProblem.builtInIssuer }
        guard !existing.contains(where: { $0.issuer == issuer }) else { throw DeveloperIssuerProblem.duplicateIssuer }
        // An origin-only entry answers host-scoped sign-in requests, so it cannot share a host with
        // any other issuer (built-in or developer). Distinct path-bearing issuers on the same host
        // (such as separate OIDF Conformance Suite aliases) may coexist as long as no origin-only
        // issuer claims that host.
        guard let parsed = URL(string: issuer), let host = parsed.host?.lowercased() else {
            throw DeveloperIssuerProblem.invalidIssuer
        }
        let isOriginOnly = parsed.path.isEmpty
        let allExisting = builtIn.union(existing.map(\.issuer)).compactMap(URL.init(string:))
        let hostConflict = allExisting.contains { other in
            guard other.host?.lowercased() == host else { return false }
            return isOriginOnly || other.path.isEmpty
        }
        guard !hostConflict else { throw DeveloperIssuerProblem.sameHostAsAnotherIssuer }
        guard existing.count < limit else { throw DeveloperIssuerProblem.tooMany }
    }
}

extension DeveloperIssuerRules {
    /// The stored entries the wallet services may use, checked again on every read by the rules a new
    /// entry has to pass. A stored entry can stop passing: a later build may list its host itself,
    /// and its certificate expires. Such an entry stays stored and is shown as not in use.
    static func usable(_ stored: [DeveloperIssuer], builtIn: Set<String>, now: Date = Date()) -> [DeveloperIssuer] {
        var kept: [DeveloperIssuer] = []
        for entry in stored.sorted(by: { $0.addedAt < $1.addedAt }) {
            guard (try? issuer(entry.issuer)) == entry.issuer,
                  (try? check(issuer: entry.issuer, existing: kept, builtIn: builtIn)) != nil,
                  (try? DeveloperCertificate.read(entry.rootDER, now: now))?.der == entry.rootDER
            else { continue }
            kept.append(entry)
        }
        return kept
    }
}

/// Reads the root a developer supplies and describes it for the confirmation screen.
nonisolated enum DeveloperCertificate {
    static let sizeLimit = 16 * 1024

    struct Summary: Equatable, Sendable {
        let der: Data
        let subject: String
        let fingerprint: String
    }

    /// One certificate, as PEM text or as DER bytes. It must be a self-issued certificate authority,
    /// valid now, with a P-256 key, which is what every chain Keyring verifies is signed with.
    static func read(_ data: Data, now: Date = Date()) throws -> Summary {
        guard !data.isEmpty, data.count <= sizeLimit else { throw DeveloperIssuerProblem.notACertificate }
        let der = try pemBody(data) ?? data
        guard let certificate = SecCertificateCreateWithData(nil, der as CFData),
              // Trailing bytes after the certificate would change the fingerprint without changing the key.
              SecCertificateCopyData(certificate) as Data == der
        else { throw DeveloperIssuerProblem.notACertificate }
        guard let subject = SecCertificateCopyNormalizedSubjectSequence(certificate) as Data?,
              let issuer = SecCertificateCopyNormalizedIssuerSequence(certificate) as Data?, subject == issuer
        else { throw DeveloperIssuerProblem.notSelfIssued }
        guard CertificateKeyIdentifiers.isCertificateAuthority(der) else {
            throw DeveloperIssuerProblem.notACertificateAuthority
        }
        guard let key = SecCertificateCopyKey(certificate),
              let attributes = SecKeyCopyAttributes(key) as? [CFString: Any],
              attributes[kSecAttrKeyType] as? String == kSecAttrKeyTypeECSECPrimeRandom as String,
              attributes[kSecAttrKeySizeInBits] as? Int == 256
        else { throw DeveloperIssuerProblem.unsupportedKey }
        guard isValid(certificate, at: now) else { throw DeveloperIssuerProblem.notValidNow }
        return Summary(
            der: der, subject: SecCertificateCopySubjectSummary(certificate) as String? ?? "",
            fingerprint: fingerprint(der))
    }

    /// SHA-256 of the DER, as the Authrim tools print it: lowercase hex with no separators.
    static func fingerprint(_ der: Data) -> String {
        SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
    }

    /// The fingerprint in groups of four, which is easier to compare by eye.
    static func grouped(_ fingerprint: String) -> String {
        stride(from: 0, to: fingerprint.count, by: 4).map { offset -> String in
            let start = fingerprint.index(fingerprint.startIndex, offsetBy: offset)
            let end = fingerprint.index(start, offsetBy: 4, limitedBy: fingerprint.endIndex) ?? fingerprint.endIndex
            return String(fingerprint[start..<end])
        }.joined(separator: " ")
    }

    /// The body of a single `CERTIFICATE` block; nil when the data is not PEM text at all.
    private static func pemBody(_ data: Data) throws -> Data? {
        guard let text = String(data: data, encoding: .utf8), text.contains("-----BEGIN") else { return nil }
        let begin = "-----BEGIN CERTIFICATE-----", end = "-----END CERTIFICATE-----"
        let blocks = text.components(separatedBy: begin)
        // Exactly one block: a bundle would leave it unclear which certificate is being trusted.
        guard blocks.count == 2, blocks[0].trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              let body = blocks[1].components(separatedBy: end).first, blocks[1].contains(end),
              blocks[1].components(separatedBy: end).dropFirst().joined()
                .trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              let der = Data(base64Encoded: body.filter { !$0.isWhitespace })
        else { throw DeveloperIssuerProblem.notACertificate }
        return der
    }

    private static func isValid(_ certificate: SecCertificate, at now: Date) -> Bool {
        var trust: SecTrust?
        guard SecTrustCreateWithCertificates(certificate, SecPolicyCreateBasicX509(), &trust) == errSecSuccess,
              let trust,
              SecTrustSetAnchorCertificates(trust, [certificate] as CFArray) == errSecSuccess,
              SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess,
              SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess,
              SecTrustSetVerifyDate(trust, now as CFDate) == errSecSuccess
        else { return false }
        return SecTrustEvaluateWithError(trust, nil)
    }
}

/// The developer issuers as the wallet services read them. The services are built once at launch,
/// so they ask this registry on every request and see an entry as soon as it is added or removed.
nonisolated final class DeveloperIssuerRegistry: Sendable {
    private let entries = OSAllocatedUnfairLock<[DeveloperIssuer]>(initialState: [])

    init(_ entries: [DeveloperIssuer] = []) {
        replace(with: entries)
    }

    func replace(with entries: [DeveloperIssuer]) {
        self.entries.withLock { $0 = entries }
    }

    var all: [DeveloperIssuer] { entries.withLock { $0 } }

    /// Whether the user added exactly this Credential Issuer identifier.
    func contains(issuer: URL) -> Bool {
        let text = issuer.absoluteString
        return entries.withLock { $0.contains { $0.issuer == text } }
    }

    /// The roots for credentials of exactly this issuer.
    func roots(forIssuer issuer: URL) -> [Data] {
        let text = issuer.absoluteString
        return entries.withLock { $0.filter { $0.issuer == text }.map(\.rootDER) }
    }

    /// The roots for a sign-in request served by `host`, which is how a request names its issuer.
    /// Only origin-only entries (no path) answer host-scoped sign-in requests.
    func roots(forHost host: String) -> [Data] {
        let name = host.lowercased()
        return entries.withLock {
            $0.filter {
                $0.issuerURL?.host?.lowercased() == name
                    && $0.issuerURL?.port == nil
                    && ($0.issuerURL?.path.isEmpty == true)
            }.map(\.rootDER)
        }
    }

    /// Unique roots added in Developer settings for any issuer (origin-only or path-bearing) on `host`.
    /// Used by general OpenID4VP + HAIP presentation verification (e.g. OIDF Conformance Suite).
    func roots(forVerifierHost host: String) -> [Data] {
        let name = host.lowercased()
        return entries.withLock { list in
            var seen = Set<Data>()
            var result: [Data] = []
            for entry in list where entry.issuerURL?.host?.lowercased() == name {
                if seen.insert(entry.rootDER).inserted {
                    result.append(entry.rootDER)
                }
            }
            return result
        }
    }
}

/// Trust anchors for non-Authrim credential types issued by an issuer the user explicitly added in
/// Settings > Developer (such as an OIDF Conformance Suite test issuer issuing `urn:eudi:pid:1`).
/// Only the root pinned for that exact issuer URL is returned — never the build's Authrim roots.
nonisolated struct DeveloperIssuerCertificateTrustSource: IssuerCertificateTrustSource {
    let developerIssuers: DeveloperIssuerRegistry

    func supports(issuer: URL, vct: String) -> Bool {
        developerIssuers.contains(issuer: issuer)
    }

    func supportsMdoc(issuer: URL, docType: String) -> Bool {
        developerIssuers.contains(issuer: issuer)
    }

    func trustedRoots(for chainDER: [Data], issuer: URL, vct: String) async throws -> [Data] {
        let roots = developerIssuers.roots(forIssuer: issuer)
        guard !roots.isEmpty else { throw WalletError.unsupportedIssuerCertificateTrust }
        return roots
    }
}

/// Where the developer issuers are kept.
nonisolated protocol DeveloperIssuerStore: Sendable {
    func loadAll() throws -> [DeveloperIssuer]
    func save(_ entry: DeveloperIssuer) throws
    func delete(_ entry: DeveloperIssuer) throws
}

/// Device-only Keychain items under their own service: not in iCloud, not in a backup file, and not
/// writable by anything outside the app, as a preferences file restored from a backup would be.
nonisolated struct KeychainDeveloperIssuerStore: DeveloperIssuerStore {
    static let service = "com.authrim.keyring.developer-issuers"
    private let keychain: KeychainStore

    init(service: String = KeychainDeveloperIssuerStore.service) {
        keychain = KeychainStore(service: service)
    }

    func loadAll() throws -> [DeveloperIssuer] {
        try keychain.loadAll(DeveloperIssuer.self, from: .device).sorted { $0.addedAt < $1.addedAt }
    }

    func save(_ entry: DeveloperIssuer) throws { try keychain.save(entry, to: .device) }
    func delete(_ entry: DeveloperIssuer) throws { try keychain.delete(id: entry.id, from: .device) }
}
