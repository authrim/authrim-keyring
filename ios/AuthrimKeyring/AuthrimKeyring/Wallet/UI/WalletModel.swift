import Foundation
import Observation

/// An offer that arrived from the scanner or a link and is waiting to be shown.
struct IncomingOffer: Identifiable, Hashable {
    let id = UUID()
    let text: String
}

/// A developer-saved wallet-initiated issuance entry shown in Identity Credential.
struct WalletInitiatedShortcut: Identifiable, Hashable, Codable {
    let id: UUID
    let issuer: URL
    let configurationId: String

    init(id: UUID = UUID(), issuer: URL, configurationId: String) {
        self.id = id
        self.issuer = issuer
        self.configurationId = configurationId
    }
}

/// What the wallet screens share: the credentials on this device and the offer on its way in.
/// It only knows the protocols, so previews and tests can supply their own services.
@Observable
final class WalletModel {
    let issuance: any CredentialIssuanceService
    let presentation: any PresentationService
    /// Answers the admin console's HAIP sign-in; nil when this build has no Authrim roots configured.
    let login: HAIPLoginClient?
    /// Answers general OpenID4VP 1.0 + HAIP 1.0 (`x509_hash` + `direct_post.jwt`) presentation requests.
    let haipPresentation: HAIPPresentationClient?
    let store: any CredentialStore
    /// Reads issuers' status lists; nil (previews, tests) means credentials are never checked.
    let statusChecker: CredentialStatusChecker?
    /// Why the last status check of a credential failed, for credentials whose status could not be
    /// read. Cleared by a verified answer. Kept in memory: it is for the quiet note and for support.
    var statusFailures: [UUID: CredentialStatusUnknownReason] = [:]
    private let trustedIssuers: [TrustedIssuer]
    private let developerIssuers: DeveloperIssuerRegistry?
    /// The build's credential issuers (`WalletDeploymentConfig.credentialIssuers`); empty without HAIP.
    private let builtInIssuers: [URL]
    private let shortcutDefaults: UserDefaults
    private static let shortcutsKey = "walletInitiatedShortcuts"

    /// Newest first.
    private(set) var credentials: [StoredCredential] = []
    /// Developer-saved wallet-initiated issuance shortcuts shown in Identity Credential.
    private(set) var walletInitiatedShortcuts: [WalletInitiatedShortcut] = []
    /// An offer opened from a link, shown once the app is unlocked.
    var incomingOffer: IncomingOffer?
    /// Kept while the app lock temporarily removes the sheet, including an issuance already in progress.
    private(set) var incomingOfferFlow: CredentialOfferFlow?
    /// Links received while an offer is on screen wait for that sheet to close.
    private var queuedIncomingOffers: [IncomingOffer] = []
    private var incomingOfferDismissalPending = false
    var queuedIncomingOfferCount: Int { queuedIncomingOffers.count }
    /// A camera offer waits until the scanner sheet has finished closing before it is presented.
    private(set) var cameraOfferWaitsForAddSheet = false
    /// A presentation request (`openid4vp://`) opened from a link, shown once the app is unlocked.
    var incomingPresentation: IncomingOffer?
    /// The credential whose detail is open.
    var detail: StoredCredential?
    var lastError: String?
    /// Set while the stored credentials cannot be read; Home offers a retry. Cleared by the next successful load.
    var loadError: String?

    init(
        issuance: any CredentialIssuanceService, store: any CredentialStore,
        presentation: any PresentationService = OpenID4VPClient(),
        login: HAIPLoginClient? = nil,
        haipPresentation: HAIPPresentationClient? = nil,
        trustedIssuers: [TrustedIssuer] = TrustedIssuer.all,
        developerIssuers: DeveloperIssuerRegistry? = nil,
        builtInIssuers: [URL] = [],
        statusChecker: CredentialStatusChecker? = nil,
        shortcutDefaults: UserDefaults = .standard
    ) {
        self.issuance = issuance
        self.presentation = presentation
        self.login = login
        self.haipPresentation = haipPresentation
        self.store = store
        self.trustedIssuers = trustedIssuers
        self.developerIssuers = developerIssuers
        self.builtInIssuers = builtInIssuers
        self.statusChecker = statusChecker
        self.shortcutDefaults = shortcutDefaults
        if let data = shortcutDefaults.data(forKey: Self.shortcutsKey),
           let saved = try? JSONDecoder().decode([WalletInitiatedShortcut].self, from: data) {
            self.walletInitiatedShortcuts = saved
        }
    }

    /// The issuers an identity credential can be requested from: this build's own and the ones the
    /// user added in Settings > Developer. Empty (so no entry is shown) when HAIP is not configured.
    var identityCredentialIssuers: [URL] {
        guard developerIssuers != nil else { return [] }
        var seen = Set<String>()
        let developerOrigins = (developerIssuers?.all.compactMap(\.issuerURL) ?? []).filter { $0.path.isEmpty }
        let all = builtInIssuers + developerOrigins
        return all.filter { seen.insert($0.absoluteString).inserted }
    }

    /// Starts the identity credential flow at `issuer` from the wallet. Same path as a scanned offer.
    func startIdentityCredential(issuer: URL) {
        guard identityCredentialIssuers.contains(issuer), let offer = IdentityCredential.offer(issuer: issuer) else { return }
        receiveCameraOffer(offer)
    }

    /// Starts a wallet-initiated issuance flow for an arbitrary issuer and credential configuration ID
    /// (used from Settings > Developer for OIDF Conformance Suite and developer testing).
    func startWalletInitiatedIssuance(issuer: URL, configurationId: String) {
        let trimmed = configurationId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              let offer = WalletInitiatedOffer.make(
                issuer: issuer, configurationId: trimmed, scheme: "openid-credential-offer")
        else { return }
        receiveOffer(offer)
    }

    /// Saves a wallet-initiated issuance shortcut so it appears in the Identity Credential list.
    @discardableResult
    func addWalletInitiatedShortcut(issuer: URL, configurationId: String) -> WalletInitiatedShortcut? {
        let trimmed = configurationId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if let existing = walletInitiatedShortcuts.first(where: {
            $0.issuer.absoluteString == issuer.absoluteString && $0.configurationId == trimmed
        }) {
            return existing
        }
        let shortcut = WalletInitiatedShortcut(issuer: issuer, configurationId: trimmed)
        walletInitiatedShortcuts.append(shortcut)
        persistShortcuts()
        return shortcut
    }

    /// Removes a saved wallet-initiated issuance shortcut.
    func removeWalletInitiatedShortcut(_ shortcut: WalletInitiatedShortcut) {
        walletInitiatedShortcuts.removeAll { $0.id == shortcut.id }
        persistShortcuts()
    }

    /// Starts a saved wallet-initiated shortcut from the Add / Identity Credential sheet.
    func startWalletInitiatedShortcut(_ shortcut: WalletInitiatedShortcut) {
        guard let offer = WalletInitiatedOffer.make(
            issuer: shortcut.issuer, configurationId: shortcut.configurationId, scheme: "openid-credential-offer")
        else { return }
        receiveCameraOffer(offer)
    }

    private func persistShortcuts() {
        if let data = try? JSONEncoder().encode(walletInitiatedShortcuts) {
            shortcutDefaults.set(data, forKey: Self.shortcutsKey)
        }
    }

    /// The public test issuers the wallet can ask itself, while their test mode is on.
    var testIssuerEntries: [TestIssuerEntry] { TestIssuerEntry.available() }

    /// Starts the offer flow for a test issuer's credential. Same path as a scanned offer.
    func startTestIssuer(_ entry: TestIssuerEntry) {
        guard testIssuerEntries.contains(entry), let offer = entry.offer else { return }
        receiveCameraOffer(offer)
    }

    /// Whether the user added this issuer in Settings > Developer.
    func isDeveloperIssuer(_ issuer: URL) -> Bool {
        developerIssuers?.contains(issuer: issuer) == true
    }

    func trust(for issuer: URL) -> IssuerTrust {
        IssuerTrust.of(issuer, trusted: trustedIssuers, credentials: credentials)
    }

    /// Records that the admin console shows the same confirmation code. Returns false when that failed.
    @discardableResult
    func confirm(_ credential: StoredCredential) -> Bool {
        // The latest stored copy, not the one a view holds: it may predate a status check.
        var confirmed = credentials.first { $0.id == credential.id } ?? credential
        confirmed.confirmedAt = .now
        do {
            try store.save(confirmed)
        } catch {
            lastError = String(localized: "The confirmation could not be saved.")
            return false
        }
        // Added when missing too: the list is stale if reading it failed right after the credential was issued.
        credentials.removeAll { $0.id == credential.id }
        credentials.append(confirmed)
        credentials.sort { $0.issuedAt > $1.issuedAt }
        return true
    }

    /// Records that the admin console accepted the key of `credential` as a second factor. Every
    /// credential sharing that key is the same factor. A failed save only loses the hint.
    func markSecondFactor(_ credential: StoredCredential) {
        let at = Date.now
        for index in credentials.indices where credentials[index].keyTag == credential.keyTag {
            guard credentials[index].secondFactorRegisteredAt == nil else { continue }
            var marked = credentials[index]
            marked.secondFactorRegisteredAt = at
            if (try? store.save(marked)) != nil { credentials[index] = marked }
        }
    }

    /// Whether deleting `credential` also deletes its holder key (no other credential uses it).
    func deletesKey(_ credential: StoredCredential) -> Bool {
        !credentials.contains { $0.id != credential.id && $0.keyTag == credential.keyTag }
    }

    /// Whether deleting every credential in `ids` deletes at least one holder key.
    func deletesAnyKey(removing ids: Set<UUID>) -> Bool {
        let remainingTags = Set(credentials.filter { !ids.contains($0.id) }.map(\.keyTag))
        return credentials.contains { ids.contains($0.id) && !remainingTags.contains($0.keyTag) }
    }

    /// Whether deleting every credential in `ids` deletes a holder key registered as a second factor.
    func deletesSecondFactorKey(removing ids: Set<UUID>) -> Bool {
        let remainingTags = Set(credentials.filter { !ids.contains($0.id) }.map(\.keyTag))
        return credentials.contains {
            ids.contains($0.id) && $0.secondFactorRegisteredAt != nil && !remainingTags.contains($0.keyTag)
        }
    }

    func load() {
        do {
            credentials = try store.loadAll().sorted { $0.issuedAt > $1.issuedAt }
            loadError = nil
            refreshStatuses()
            let current = credentials
            Task { await IdentityDocumentRegistrationSync.sync(current) }
        } catch {
            loadError = String(localized: "The credentials could not be read.")
        }
    }

    /// Replaces the copy of a credential that is already on the list, without touching the store.
    func replaceInMemory(_ credential: StoredCredential) {
        guard let index = credentials.firstIndex(where: { $0.id == credential.id }) else { return }
        credentials[index] = credential
    }

    /// Deletes the credential and its key. Returns false when that failed.
    @discardableResult
    func remove(_ credential: StoredCredential) -> Bool {
        do {
            try store.delete(credential)
        } catch {
            lastError = String(localized: "The credential could not be removed.")
            return false
        }
        credentials.removeAll { $0.id == credential.id }
        statusFailures.removeValue(forKey: credential.id)
        if detail?.id == credential.id { detail = nil }
        return true
    }

    /// Deletes every credential in `ids` and any holder keys no longer used by remaining credentials.
    /// Returns the IDs that could not be removed (empty when every selected credential was deleted).
    @discardableResult
    func remove(ids: Set<UUID>) -> Set<UUID> {
        let targets = credentials.filter { ids.contains($0.id) }
        guard !targets.isEmpty else { return [] }
        var failed = Set<UUID>()
        var removed = Set<UUID>()
        for credential in targets {
            do {
                try store.delete(credential)
                removed.insert(credential.id)
                statusFailures.removeValue(forKey: credential.id)
                if detail?.id == credential.id { detail = nil }
            } catch {
                failed.insert(credential.id)
            }
        }
        if !removed.isEmpty {
            credentials.removeAll { removed.contains($0.id) }
        }
        if !failed.isEmpty {
            if removed.isEmpty {
                lastError = String(localized: "The selected credentials could not be removed.")
            } else {
                lastError = String(localized: "\(failed.count) credentials could not be removed.")
            }
        }
        return failed
    }

    /// Takes an OpenID4VCI, HAIP VCI or OpenID4VP link opened from outside the app.
    func handle(url: URL) {
        if PresentationLink.isRequest(url.absoluteString) || HAIPLoginLink.isLoginLink(url.absoluteString) {
            incomingPresentation = IncomingOffer(text: url.absoluteString)
            return
        }
        guard CredentialOfferLink.isOffer(url.absoluteString) else { return }
        receiveOffer(url.absoluteString)
    }

    /// Camera and deep links use the same app-owned flow so returning from a locked app resumes it.
    func receiveOffer(_ text: String) {
        let offer = IncomingOffer(text: text)
        if incomingOffer != nil || incomingOfferDismissalPending || !queuedIncomingOffers.isEmpty {
            queuedIncomingOffers.append(offer)
        } else {
            presentIncomingOffer(offer)
        }
    }

    func receiveCameraOffer(_ text: String) {
        if incomingOffer == nil && !incomingOfferDismissalPending && queuedIncomingOffers.isEmpty {
            cameraOfferWaitsForAddSheet = true
        }
        receiveOffer(text)
    }

    private func presentIncomingOffer(_ offer: IncomingOffer) {
        incomingOfferFlow = CredentialOfferFlow(offer: offer.text)
        incomingOffer = offer
    }

    func addAccountSheetDidDismiss() {
        cameraOfferWaitsForAddSheet = false
    }

    func closeIncomingOffer() {
        incomingOfferDismissalPending = true
        incomingOffer = nil
        incomingOfferFlow = nil
        cameraOfferWaitsForAddSheet = false
    }

    /// Called after SwiftUI has fully dismissed the previous sheet, so the next one can present.
    func incomingOfferSheetDidDismiss() {
        incomingOfferDismissalPending = false
        guard incomingOffer == nil, !queuedIncomingOffers.isEmpty else { return }
        presentIncomingOffer(queuedIncomingOffers.removeFirst())
    }

    /// Clear the transaction code in the app switcher. When the lock removes the Add sheet,
    /// its pending handoff may proceed after unlock; without a lock, wait for onDismiss.
    func suspendIncomingOfferForBackground(removesAddAccountSheet: Bool) {
        incomingOfferFlow?.transactionCode = ""
        if removesAddAccountSheet { cameraOfferWaitsForAddSheet = false }
    }
}

enum CredentialOfferLink {
    /// Whether scanned or opened text is a credential offer link (the scheme is case-insensitive).
    static func isOffer(_ text: String) -> Bool {
        let normalized = text.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return CredentialOfferParser.schemes.contains { normalized.hasPrefix($0 + ":") }
    }
}

extension URL {
    /// The part of an issuer address the user should compare: host, and port if not the default.
    var walletHost: String {
        let host = host(percentEncoded: false) ?? absoluteString
        guard let port else { return host }
        return "\(host):\(port)"
    }
}
