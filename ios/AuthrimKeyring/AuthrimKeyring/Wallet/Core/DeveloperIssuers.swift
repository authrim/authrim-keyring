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

    /// The identifier as typed: https, a public host in lowercase, and nothing after it (no port, no
    /// path, no query, no fragment). A sign-in request names its issuer by host alone, so an entry
    /// has to be the whole host: with a path it would also answer for another issuer on that host.
    static func issuer(_ text: String) throws -> String {
        let entry = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let parsed = URL(string: entry), (try? WalletHTTP.requireHTTPS(parsed, "The issuer")) != nil,
              parsed.absoluteString == entry, !entry.hasSuffix("/"), parsed.query == nil, parsed.fragment == nil,
              parsed.port == nil, parsed.path.isEmpty, let host = parsed.host, host == host.lowercased(),
              entry == "https://" + host
        else { throw DeveloperIssuerProblem.invalidIssuer }
        return entry
    }

    /// Checks a new entry against what is already there.
    static func check(issuer: String, existing: [DeveloperIssuer], builtIn: Set<String>) throws {
        guard !builtIn.contains(issuer) else { throw DeveloperIssuerProblem.builtInIssuer }
        guard !existing.contains(where: { $0.issuer == issuer }) else { throw DeveloperIssuerProblem.duplicateIssuer }
        // The build may list an issuer with a path. Its host is still taken: the added root would
        // otherwise be offered for that issuer's sign-in requests too.
        let host = URL(string: issuer)?.host?.lowercased()
        let taken = builtIn.union(existing.map(\.issuer)).compactMap { URL(string: $0)?.host?.lowercased() }
        guard let host, !taken.contains(host) else { throw DeveloperIssuerProblem.sameHostAsAnotherIssuer }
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
    func roots(forHost host: String) -> [Data] {
        let name = host.lowercased()
        return entries.withLock {
            $0.filter { $0.issuerURL?.host?.lowercased() == name && $0.issuerURL?.port == nil }.map(\.rootDER)
        }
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
