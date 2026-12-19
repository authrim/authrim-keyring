import Foundation
import Testing
@testable import AuthrimKeyring

@Suite
struct DeveloperIssuersTests {
    private var root: Data { Data(base64Encoded: AuthrimPKIFixture.root)! }
    private var issuingCA: Data { Data(base64Encoded: AuthrimPKIFixture.issuingCA)! }
    private let issuer = URL(string: "https://id.example.com")!
    /// Self-signed P-256 certificates made with openssl for these tests: `CA:FALSE`, and `CA:TRUE`
    /// with a key usage of `digitalSignature` only.
    private static let selfSignedLeaf = "MIIBgDCCASegAwIBAgIUFxECcDuMCRCK0pKk66WkB1M+B3wwCgYIKoZIzj0EAwIwKDEmMCQGA1UEAwwdS2V5cmluZyBUZXN0IFNlbGYtU2lnbmVkIExlYWYwHhcNMjYxMjE0MjMwNzAyWhcNMzYxMjExMjMwNzAyWjAoMSYwJAYDVQQDDB1LZXlyaW5nIFRlc3QgU2VsZi1TaWduZWQgTGVhZjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABAwqdI4Y91NUWPgXiRDMPJoirz27eWrUWrfM5XoCk0M4duyXG6DndEV/XQADuDDimSr4GnVvxQP2ea09CfEbpY6jLzAtMB0GA1UdDgQWBBTy8uuCCefICFRShosVibz7fY+YXzAMBgNVHRMBAf8EAjAAMAoGCCqGSM49BAMCA0cAMEQCIChb95Ii7z3Kmannirumx23RnPHGPXBQ184b/W6S11ynAiBmzupirSDIAFveovYwXrWudal8VkTmLHkZv6K0qLkrBw=="
    private static let caWithoutCertSign = "MIIBmTCCAUCgAwIBAgIUEwnXYP7SUPKBIdqxoYizFQc3g88wCgYIKoZIzj0EAwIwKzEpMCcGA1UEAwwgS2V5cmluZyBUZXN0IENBIFdpdGhvdXQgQ2VydFNpZ24wHhcNMjYxMjE0MjMwNzAyWhcNMzYxMjExMjMwNzAyWjArMSkwJwYDVQQDDCBLZXlyaW5nIFRlc3QgQ0EgV2l0aG91dCBDZXJ0U2lnbjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABAwqdI4Y91NUWPgXiRDMPJoirz27eWrUWrfM5XoCk0M4duyXG6DndEV/XQADuDDimSr4GnVvxQP2ea09CfEbpY6jQjBAMB0GA1UdDgQWBBTy8uuCCefICFRShosVibz7fY+YXzAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIHgDAKBggqhkjOPQQDAgNHADBEAiAy8YdUP3xu8xOCwPl3dsKlYzgmbFHOybU6/8o5FECxGwIgOUDb453Wr8VcCG7sNSqzLqHdlh7vL3cQRdjPxGaitGk="

    private func entry(_ issuer: String = "https://id.example.com", root: Data? = nil) -> DeveloperIssuer {
        DeveloperIssuer(id: UUID(), issuer: issuer, rootDER: root ?? self.root, addedAt: .now)
    }

    private func pem(_ der: Data) -> Data {
        Data("-----BEGIN CERTIFICATE-----\n\(der.base64EncodedString(options: .lineLength64Characters))\n-----END CERTIFICATE-----\n".utf8)
    }

    // MARK: Issuer identifier

    @Test func acceptsAnExactHTTPSOrigin() throws {
        #expect(try DeveloperIssuerRules.issuer("  https://id.example.com\n") == "https://id.example.com")
        #expect(
            try DeveloperIssuerRules.issuer("https://www.certification.openid.net/test/a/authrim-wallet/")
                == "https://www.certification.openid.net/test/a/authrim-wallet/"
        )
        #expect(try DeveloperIssuerRules.issuer("https://id.example.com/tenant") == "https://id.example.com/tenant")
    }

    @Test func refusesIdentifiersTheWalletCouldNotMatchExactly() {
        for text in [
            "", "id.example.com", "http://id.example.com", "https://id.example.com/", "https://id.example.com:8443",
            "https://id.example.com?x=1", "https://id.example.com#a", "https://ID.example.com", "https://localhost",
            "https://10.0.0.1", "https://user@id.example.com", "HTTPS://id.example.com",
            "https://id.example.com/a/../b", "https://id.example.com/a//b",
            "https://id.example.com./", "https://id.example.com:443",
        ] {
            #expect(throws: DeveloperIssuerProblem.invalidIssuer, "\(text)") { try DeveloperIssuerRules.issuer(text) }
        }
    }

    @Test func refusesBuiltInDuplicateAndOverflowingEntries() throws {
        let name = "https://id.example.com"
        #expect(throws: DeveloperIssuerProblem.builtInIssuer) {
            try DeveloperIssuerRules.check(issuer: name, existing: [], builtIn: [name])
        }
        #expect(throws: DeveloperIssuerProblem.duplicateIssuer) {
            try DeveloperIssuerRules.check(issuer: name, existing: [entry()], builtIn: [])
        }
        let full = (0..<DeveloperIssuerRules.limit).map { entry("https://n\($0).example.com") }
        #expect(throws: DeveloperIssuerProblem.tooMany) {
            try DeveloperIssuerRules.check(issuer: name, existing: full, builtIn: [])
        }
        // A sign-in request names its issuer by host, so a host another issuer uses is taken.
        #expect(throws: DeveloperIssuerProblem.sameHostAsAnotherIssuer) {
            try DeveloperIssuerRules.check(issuer: name, existing: [], builtIn: ["https://id.example.com/tenant"])
        }
        try DeveloperIssuerRules.check(issuer: name, existing: [entry("https://other.example.com")], builtIn: [])
    }

    // MARK: Certificate

    @Test func readsARootAsPEMOrDERWithTheSameFingerprint() throws {
        let der = try DeveloperCertificate.read(root)
        let text = try DeveloperCertificate.read(pem(root))
        #expect(der == text && der.der == root)
        #expect(der.subject == "Authrim Test Root CA")
        #expect(der.fingerprint.count == 64 && der.fingerprint == der.fingerprint.lowercased())
        #expect(DeveloperCertificate.grouped("abcdef0123").split(separator: " ") == ["abcd", "ef01", "23"])
    }

    @Test func refusesWhatIsNotOneValidRoot() throws {
        #expect(throws: DeveloperIssuerProblem.notSelfIssued) { try DeveloperCertificate.read(issuingCA) }
        #expect(throws: DeveloperIssuerProblem.notACertificate) { try DeveloperCertificate.read(Data("hello".utf8)) }
        #expect(throws: DeveloperIssuerProblem.notACertificate) { try DeveloperCertificate.read(Data()) }
        #expect(throws: DeveloperIssuerProblem.notACertificate) { try DeveloperCertificate.read(root + Data([0])) }
        #expect(throws: DeveloperIssuerProblem.notACertificate) { try DeveloperCertificate.read(pem(root) + pem(issuingCA)) }
        #expect(throws: DeveloperIssuerProblem.notACertificate) {
            try DeveloperCertificate.read(Data(repeating: 0x30, count: DeveloperCertificate.sizeLimit + 1))
        }
        // Self-issued, but not allowed to sign certificates: path validation would not ask this of an anchor.
        let notCA = try #require(Data(base64Encoded: Self.selfSignedLeaf))
        let noCertSign = try #require(Data(base64Encoded: Self.caWithoutCertSign))
        #expect(throws: DeveloperIssuerProblem.notACertificateAuthority) { try DeveloperCertificate.read(notCA) }
        #expect(throws: DeveloperIssuerProblem.notACertificateAuthority) { try DeveloperCertificate.read(noCertSign) }
        #expect(CertificateKeyIdentifiers.isCertificateAuthority(root))
        #expect(CertificateKeyIdentifiers.isCertificateAuthority(issuingCA))
        #expect(!CertificateKeyIdentifiers.isCertificateAuthority(Data(base64Encoded: AuthrimPKIFixture.leaf)!))
        let afterExpiry = Date(timeIntervalSince1970: 2_200_000_000)
        #expect(throws: DeveloperIssuerProblem.notValidNow) { try DeveloperCertificate.read(root, now: afterExpiry) }
    }

    // MARK: Scope of an added root

    @Test func theRegistryAnswersForTheAddedIssuerOnly() {
        let registry = DeveloperIssuerRegistry([entry()])
        #expect(registry.contains(issuer: issuer))
        #expect(!registry.contains(issuer: URL(string: "https://id.example.com/other")!))
        #expect(registry.roots(forIssuer: URL(string: "https://id.example.com/other")!).isEmpty)
        #expect(registry.roots(forIssuer: issuer) == [root])
        #expect(registry.roots(forIssuer: URL(string: "https://other.example.com")!).isEmpty)
        #expect(registry.roots(forHost: "ID.example.com") == [root])
        #expect(registry.roots(forHost: "other.example.com").isEmpty)
        registry.replace(with: [])
        #expect(!registry.contains(issuer: issuer) && registry.roots(forHost: "id.example.com").isEmpty)

        // Path-bearing developer issuers (e.g. OIDF Conformance Suite aliases) do not answer host-scoped sign-in.
        let pathIssuer = URL(string: "https://www.certification.openid.net/test/a/alias/")!
        let pathRegistry = DeveloperIssuerRegistry([entry(pathIssuer.absoluteString)])
        #expect(pathRegistry.contains(issuer: pathIssuer))
        #expect(pathRegistry.roots(forIssuer: pathIssuer) == [root])
        #expect(pathRegistry.roots(forHost: "www.certification.openid.net").isEmpty)

        // DeveloperIssuerCertificateTrustSource trusts any VCT for the exact added issuer using only its own root.
        let devTrust = DeveloperIssuerCertificateTrustSource(developerIssuers: pathRegistry)
        #expect(devTrust.supports(issuer: pathIssuer, vct: "urn:eudi:pid:1"))
        #expect(!devTrust.supports(issuer: URL(string: "https://other.example.com")!, vct: "urn:eudi:pid:1"))
    }

    @Test func theCATrustSourceAddsTheRootForThatIssuerOnly() async throws {
        let builtIn = try #require(Data(base64Encoded: IssuerX509VerifierTests.root))
        let source = AuthrimCATrustSource(roots: [builtIn], developerIssuers: DeveloperIssuerRegistry([entry()]))
        let vct = AuthrimCATrustSource.adminVCT
        #expect(try await source.trustedRoots(for: [], issuer: issuer, vct: vct) == [builtIn, root])
        let other = URL(string: "https://other.example.com")!
        #expect(try await source.trustedRoots(for: [], issuer: other, vct: vct) == [builtIn])
        await #expect(throws: WalletError.self) {
            _ = try await source.trustedRoots(for: [], issuer: self.issuer, vct: "https://example.com/other")
        }
    }

    @Test func keyAttestationTrustCoversAnAddedIssuer() async throws {
        let registry = DeveloperIssuerRegistry([entry()])
        let trust = PinnedKeyAttestationTrust(roots: [root], issuers: ["https://built-in.example.com"], developerIssuers: registry)
        #expect(try await trust.trustedRoots(for: "", issuer: issuer) == [root])
        registry.replace(with: [])
        await #expect(throws: WalletError.self) { _ = try await trust.trustedRoots(for: "", issuer: self.issuer) }
    }

    @Test func storedEntriesAreCheckedAgainOnEveryRead() throws {
        let good = entry()
        let badPath = entry("https://path.example.com/a/../b")
        let notCA = entry("https://leaf.example.com", root: try #require(Data(base64Encoded: Self.selfSignedLeaf)))
        let sameHost = DeveloperIssuer(
            id: UUID(), issuer: "https://id.example.com", rootDER: root, addedAt: good.addedAt.addingTimeInterval(1))
        let stored = [sameHost, notCA, badPath, good]
        #expect(DeveloperIssuerRules.usable(stored, builtIn: []) == [good])
        // A later build that lists the host itself takes it back from the stored entry.
        #expect(DeveloperIssuerRules.usable(stored, builtIn: ["https://id.example.com/tenant"]).isEmpty)
        let afterExpiry = Date(timeIntervalSince1970: 2_200_000_000)
        #expect(DeveloperIssuerRules.usable([good], builtIn: [], now: afterExpiry).isEmpty)
    }

    @Test @MainActor func theModelKeepsAnUnusableEntryButDoesNotUseIt() throws {
        let store = MemoryDeveloperIssuerStore()
        store.items = [entry()]
        let registry = DeveloperIssuerRegistry()
        let model = DeveloperIssuersModel(
            info: .init(
                clientID: "keyring-ios", redirectURI: URL(string: "https://keyring.example.net/oauth/callback")!,
                providerIssuer: URL(string: "https://provider.example.net")!, providerRoots: []),
            builtInIssuers: ["https://id.example.com"], store: store, registry: registry)
        model.load()
        #expect(model.entries.count == 1 && model.unused == [store.items[0].id] && !registry.contains(issuer: issuer))
    }

    // MARK: Model

    @Test @MainActor func addingAndRemovingReachesTheServicesAtOnce() throws {
        let store = MemoryDeveloperIssuerStore()
        let registry = DeveloperIssuerRegistry()
        let model = DeveloperIssuersModel(
            info: .init(
                clientID: "keyring-ios", redirectURI: URL(string: "https://keyring.example.net/oauth/callback")!,
                providerIssuer: URL(string: "https://provider.example.net")!, providerRoots: [root]),
            builtInIssuers: ["https://built-in.example.com"], store: store, registry: registry)
        let certificate = try DeveloperCertificate.read(root)

        #expect(throws: DeveloperIssuerProblem.builtInIssuer) {
            try model.add(issuer: "https://built-in.example.com", certificate: certificate)
        }
        try model.add(issuer: "https://id.example.com", certificate: certificate)
        #expect(registry.contains(issuer: issuer) && store.items.count == 1)
        #expect(throws: DeveloperIssuerProblem.duplicateIssuer) {
            try model.add(issuer: "https://id.example.com", certificate: certificate)
        }

        // A fresh model over the same store sees the entry after `load`.
        let later = DeveloperIssuerRegistry()
        let reopened = DeveloperIssuersModel(info: model.info, builtInIssuers: [], store: store, registry: later)
        reopened.load()
        #expect(reopened.entries.map(\.issuer) == ["https://id.example.com"] && later.contains(issuer: issuer))

        try model.remove(try #require(model.entries.first))
        #expect(!registry.contains(issuer: issuer) && store.items.isEmpty && model.entries.isEmpty)
    }

    @Test @MainActor func anUnreadableStoreChangesNoTrust() {
        let store = MemoryDeveloperIssuerStore()
        let registry = DeveloperIssuerRegistry([entry()])
        store.failsToLoad = true
        let model = DeveloperIssuersModel(
            info: .init(
                clientID: "keyring-ios", redirectURI: URL(string: "https://keyring.example.net/oauth/callback")!,
                providerIssuer: URL(string: "https://provider.example.net")!, providerRoots: []),
            builtInIssuers: [], store: store, registry: registry)
        model.load()
        #expect(model.loadError != nil && registry.contains(issuer: issuer))
    }
}

private final class MemoryDeveloperIssuerStore: DeveloperIssuerStore, @unchecked Sendable {
    struct Unreadable: Error {}
    var items: [DeveloperIssuer] = []
    var failsToLoad = false
    func loadAll() throws -> [DeveloperIssuer] {
        if failsToLoad { throw Unreadable() }
        return items
    }
    func save(_ entry: DeveloperIssuer) throws { items.append(entry) }
    func delete(_ entry: DeveloperIssuer) throws { items.removeAll { $0.id == entry.id } }
}
