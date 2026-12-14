import Foundation
import Observation

/// What Settings > Developer shows and changes: the issuers the user added, and what an Authrim
/// deployment must be told about this wallet before it issues to it.
@Observable
final class DeveloperIssuersModel {
    /// The values an Authrim deployment's wallet allowlist needs for this build.
    struct WalletInfo: Equatable {
        let clientID: String
        let redirectURI: URL
        let providerIssuer: URL
        let providerRoots: [Data]
    }

    let info: WalletInfo
    /// The issuers the build itself lists, shown for reference.
    let builtInIssuers: [String]
    private(set) var entries: [DeveloperIssuer] = []
    /// Stored entries the wallet does not use: they no longer pass the rules a new entry has to pass.
    private(set) var unused: Set<UUID> = []
    /// Set while the stored entries cannot be read.
    private(set) var loadError: String?

    private let store: any DeveloperIssuerStore
    private let registry: DeveloperIssuerRegistry
    private let http: WalletHTTP

    init(
        info: WalletInfo, builtInIssuers: Set<String>, store: any DeveloperIssuerStore,
        registry: DeveloperIssuerRegistry, http: WalletHTTP = WalletHTTP()
    ) {
        self.info = info
        self.builtInIssuers = builtInIssuers.sorted()
        self.store = store
        self.registry = registry
        self.http = http
    }

    /// Reads the stored entries into the list and into the registry the wallet services ask.
    func load() {
        do {
            entries = try store.loadAll()
            loadError = nil
        } catch {
            // The registry keeps what it had: an unreadable Keychain must not grant or drop trust by itself.
            loadError = error.localizedDescription
            return
        }
        publish()
    }

    /// Hands the entries that still pass the rules to the wallet services.
    private func publish() {
        let usable = DeveloperIssuerRules.usable(entries, builtIn: Set(builtInIssuers))
        unused = Set(entries.map(\.id)).subtracting(usable.map(\.id))
        registry.replace(with: usable)
    }

    /// The identifier as it will be stored, or the reason it cannot be added.
    func checkedIssuer(_ text: String) throws -> String {
        let issuer = try DeveloperIssuerRules.issuer(text)
        try DeveloperIssuerRules.check(issuer: issuer, existing: entries, builtIn: Set(builtInIssuers))
        return issuer
    }

    /// Downloads one certificate (PEM or DER) from an https address. Nothing is trusted yet: the
    /// caller shows the fingerprint and the user confirms it.
    func fetchCertificate(from text: String) async throws -> DeveloperCertificate.Summary {
        guard let url = URL(string: text.trimmingCharacters(in: .whitespacesAndNewlines)),
              let checked = try? WalletHTTP.requireHTTPS(url, "The certificate address")
        else { throw WalletError.invalidRequest("Enter an https address.") }
        let response = try await http.send(
            checked, headers: ["Accept": "application/x-pem-file, application/pkix-cert, text/plain, */*"],
            maxBytes: DeveloperCertificate.sizeLimit, origin: checked)
        guard response.status == 200 else {
            throw WalletError.network("The certificate could not be downloaded (HTTP \(response.status)).")
        }
        return try DeveloperCertificate.read(response.data)
    }

    func add(issuer text: String, certificate: DeveloperCertificate.Summary) throws {
        let issuer = try checkedIssuer(text)
        let entry = DeveloperIssuer(id: UUID(), issuer: issuer, rootDER: certificate.der, addedAt: Date())
        try store.save(entry)
        entries.append(entry)
        publish()
    }

    func remove(_ entry: DeveloperIssuer) throws {
        try store.delete(entry)
        entries.removeAll { $0.id == entry.id }
        publish()
    }
}

extension DeveloperIssuerProblem {
    var message: String {
        switch self {
        case .invalidIssuer:
            String(localized: "Enter the issuer as an https address with a lowercase host and nothing after it, for example https://id.example.com.")
        case .builtInIssuer: String(localized: "This build already accepts this issuer.")
        case .sameHostAsAnotherIssuer: String(localized: "Another issuer on this host is already accepted.")
        case .notACertificateAuthority: String(localized: "This certificate is not a certificate authority. Use the root of the issuer’s credential CA.")
        case .duplicateIssuer: String(localized: "This issuer is already in the list. Remove it first to change its certificate.")
        case .tooMany: String(localized: "The list is full. Remove an issuer first.")
        case .notACertificate: String(localized: "This is not a single X.509 certificate in PEM or DER form.")
        case .notSelfIssued: String(localized: "This is not a root certificate. Use the root of the issuer’s credential CA, not the issuing certificate.")
        case .notValidNow: String(localized: "This certificate is expired or not valid yet.")
        case .unsupportedKey: String(localized: "This certificate does not hold a P-256 key.")
        }
    }
}
