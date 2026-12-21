import Foundation

/// The end-user identity credential of Authrim (`AuthrimIdentityCredential`): what the wallet knows
/// about getting it from the wallet itself (there is no offer link), replacing an older one, and
/// showing its claims. It is never an administrator credential: it has no `sub` and no second factor.
nonisolated enum IdentityCredential {
    static let configurationId = "AuthrimIdentityCredential"
    static var vct: String { AuthrimCATrustSource.identityVCT }

    // MARK: Wallet-initiated offer

    /// An inline `haip-vci` offer of the identity credential with the authorization code grant and no
    /// `issuer_state`, so the existing offer flow (preview, sign-in, issuance) runs unchanged.
    /// `issuer` is the Credential Issuer identifier exactly as the build or the developer entry lists it.
    static func offer(issuer: URL) -> String? {
        WalletInitiatedOffer.make(issuer: issuer, configurationId: configurationId, scheme: "haip-vci")
    }

    /// Whether `text` is such an offer: only the identity credential, authorization code, no state.
    static func isWalletInitiated(offer text: String) -> Bool {
        guard case .inline(let data)? = try? CredentialOfferParser.source(of: text),
              let parsed = try? CredentialOfferParser.parse(json: data)
        else { return false }
        return parsed.configurationIds == [configurationId]
            && parsed.grant == .authorizationCode(issuerState: nil, authorizationServer: nil)
    }

    // MARK: Replacement

    /// Claims that say who the holder is. `StoredCredential.claims` is keyed by claim name (the JSON
    /// name, never a localized label), with the disclosed value as text.
    static let personClaims = ["email", "given_name", "family_name", "birthdate"]

    /// The credentials the issuer revoked when it issued `new`: older ones of the same issuer and type.
    /// The server keeps one identity credential per user, and the credential has no `sub`, so another
    /// person's credential on this device must stay. An old one counts as the same person only when
    /// it and `new` share at least one of `personClaims` and agree on every one both carry.
    /// Nothing of another type or issuer, never `new` itself, and never an id in `batch`.
    static func superseded(
        by new: StoredCredential, in credentials: [StoredCredential], excluding batch: Set<UUID> = []
    ) -> [StoredCredential] {
        guard !new.isMdoc, new.vct == vct else { return [] }
        return credentials.filter {
            !$0.isMdoc && $0.id != new.id && !batch.contains($0.id) && $0.issuer == new.issuer && $0.vct == vct
                && $0.issuedAt <= new.issuedAt && isSamePerson($0, new)
        }
    }

    static func isSamePerson(_ old: StoredCredential, _ new: StoredCredential) -> Bool {
        var shared = 0
        for name in personClaims {
            guard let a = old.claims[name], let b = new.claims[name] else { continue }
            guard a == b else { return false }
            shared += 1
        }
        return shared > 0
    }

    /// Removes what `new` replaces. A failure leaves the old credential (the issuance has succeeded
    /// either way). The store keeps a holder key that another credential, `new` included, still uses.
    @discardableResult
    static func removeSuperseded(
        by new: StoredCredential, from store: any CredentialStore, excluding batch: Set<UUID> = []
    ) -> Int {
        guard let stored = try? store.loadAll() else { return 0 }
        var removed = 0
        for old in superseded(by: new, in: stored, excluding: batch) where (try? store.delete(old)) != nil { removed += 1 }
        return removed
    }

    // MARK: Display

    /// `YYYY-MM-DD` as a date in the person's language. The day is never shifted by a time zone;
    /// anything else (a partial or malformed date) returns nil and is shown as the issuer wrote it.
    static func birthdateText(_ iso: String, locale: Locale = .current) -> String? {
        guard let match = iso.wholeMatch(of: /(\d{4})-(\d{2})-(\d{2})/),
              let year = Int(match.1), let month = Int(match.2), let day = Int(match.3)
        else { return nil }
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC") ?? .gmt
        let parts = DateComponents(calendar: calendar, timeZone: calendar.timeZone, year: year, month: month, day: day)
        // A date that rolled over (February 30) is not a date.
        guard let date = calendar.date(from: parts) else { return nil }
        let check = calendar.dateComponents([.year, .month, .day], from: date)
        guard check.year == year, check.month == month, check.day == day else { return nil }
        let formatter = DateFormatter()
        formatter.locale = locale
        formatter.calendar = calendar
        formatter.timeZone = calendar.timeZone
        formatter.dateStyle = .long
        formatter.timeStyle = .none
        return formatter.string(from: date)
    }

    /// Given and family name in the order of the person's language.
    static func holderName(given: String?, family: String?, locale: Locale = .current) -> String? {
        var parts = PersonNameComponents()
        parts.givenName = given.flatMap { $0.isEmpty ? nil : $0 }
        parts.familyName = family.flatMap { $0.isEmpty ? nil : $0 }
        guard parts.givenName != nil || parts.familyName != nil else { return nil }
        return parts.formatted(.name(style: .medium).locale(locale))
    }
}

extension StoredCredential {
    var isIdentityCredential: Bool { !isMdoc && vct == IdentityCredential.vct }

    /// Whether the issuing service shows the confirmation code for the person to compare. Only the
    /// Authrim admin console does, for the administrator credential.
    var issuerShowsConfirmationCode: Bool { !isMdoc && vct == AuthrimCATrustSource.adminVCT }

    /// The text to show for one claim row. The identity credential's `birthdate` is written as a date,
    /// and a structured value (an object or a list) of any credential as readable lines.
    func displayValue(claimID: String, value: String, locale: Locale = .current) -> String {
        guard isIdentityCredential, Self.birthdateRowIDs.contains(claimID) else { return ClaimValueText.readable(value) }
        return IdentityCredential.birthdateText(value, locale: locale) ?? value
    }

    private static let birthdateRowIDs: Set<String> = {
        let encoded = Base64URL.encode(Data("birthdate".utf8))
        return ["n" + encoded, "raw:" + encoded, "raw:birthdate"]
    }()
}

extension ParsedOffer.Grant {
    /// An authorization code grant without `issuer_state` holds nothing single-use: after a failure the
    /// same preview can start a new authorization, so the pending offer is kept for another try.
    var allowsFreshAuthorization: Bool {
        if case .authorizationCode(nil, _) = self { true } else { false }
    }
}

/// An inline offer the wallet writes itself, for an issuer that has no offer link to hand out: one
/// credential, the authorization code grant, no `issuer_state`. The ordinary offer flow runs on it.
nonisolated enum WalletInitiatedOffer {
    static func make(issuer: URL, configurationId: String, scheme: String) -> String? {
        let object: [String: Any] = [
            "credential_issuer": issuer.absoluteString,
            "credential_configuration_ids": [configurationId],
            "grants": ["authorization_code": [String: Any]()],
        ]
        guard let json = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]) else { return nil }
        let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
        guard let encoded = String(decoding: json, as: UTF8.self).addingPercentEncoding(withAllowedCharacters: unreserved)
        else { return nil }
        return "\(scheme)://?credential_offer=\(encoded)"
    }
}

/// A public test issuer the wallet can ask for a credential itself. Shown only while the matching
/// test mode is on, and never an issuer Keyring vouches for.
nonisolated struct TestIssuerEntry: Identifiable, Sendable, Hashable {
    let id: String
    let name: String
    let credentialName: String
    let issuer: URL
    let configurationId: String
    let category: EUDITestMode.Category

    var offer: String? {
        WalletInitiatedOffer.make(issuer: issuer, configurationId: configurationId, scheme: "openid-credential-offer")
    }

    /// The EUDI reference issuer's test credentials, in the groups Settings switches on and off.
    static let eudi: [TestIssuerEntry] = [
        // SD-JWT VC
        eudi("pid", "PID", "eu.europa.ec.eudi.pid_vc_sd_jwt", .pid),
        eudi("ehic", "EHIC", "eu.europa.ec.eudi.ehic_sd_jwt_vc", .pubEAA),
        eudi("hiid", "Health ID", "eu.europa.ec.eudi.hiid_sd_jwt_vc", .pubEAA),
        eudi("iban", "IBAN", "eu.europa.ec.eudi.iban_sd_jwt_vc", .other),
        eudi("msisdn", "MSISDN", "eu.europa.ec.eudi.msisdn_sd_jwt_vc", .other),
        eudi("pda1", "PDA1", "eu.europa.ec.eudi.pda1_sd_jwt_vc", .other),
        eudi("por", "Power of Representation", "eu.europa.ec.eudi.por_sd_jwt_vc", .other),
        eudi("tax", "Tax Number", "eu.europa.ec.eudi.tax_sd_jwt_vc", .other),
        eudi("tax-residency", "Tax Residency", "eu.europa.ec.eudi.tax_residency_vc_sd_jwt", .other),
        eudi("diploma", "Diploma", "eu.europa.ec.eudi.diploma_vc_sd_jwt", .other),
        eudi("learning", "Learning Credential", "eu.europa.ec.eudi.learning_credential_vc_sd_jwt", .other),
        // ISO mdoc
        eudiMdoc("pid", "PID", "eu.europa.ec.eudi.pid_mdoc", .pid),
        eudiMdoc("ehic", "EHIC", "eu.europa.ec.eudi.ehic_mdoc", .pubEAA),
        eudiMdoc("hiid", "Health ID", "eu.europa.ec.eudi.hiid_mdoc", .pubEAA),
        eudiMdoc("mdl", "mDL", "eu.europa.ec.eudi.mdl_mdoc", .other),
        eudiMdoc("photoid", "Photo ID", "eu.europa.ec.eudi.photoid", .other),
        eudiMdoc("cor", "Certificate of Residence", "eu.europa.ec.eudi.cor_mdoc", .other),
        eudiMdoc("employee", "Employee ID", "eu.europa.ec.eudi.employee_mdoc", .other),
        eudiMdoc("iban", "IBAN", "eu.europa.ec.eudi.iban_mdoc", .other),
        eudiMdoc("loyalty", "Loyalty", "eu.europa.ec.eudi.loyalty_mdoc", .other),
        eudiMdoc("msisdn", "MSISDN", "eu.europa.ec.eudi.msisdn_mdoc", .other),
        eudiMdoc("pda1", "PDA1", "eu.europa.ec.eudi.pda1_mdoc", .other),
        eudiMdoc("por", "Power of Representation", "eu.europa.ec.eudi.por_mdoc", .other),
        eudiMdoc("seafarer", "Seafarer", "eu.europa.ec.eudi.seafarer_mdoc", .other),
        eudiMdoc("tax", "Tax Number", "eu.europa.ec.eudi.tax_mdoc", .other),
        eudiMdoc("reservation", "Reservation", "org.iso.18013.5.1.reservation_mdoc", .other),
    ]

    static var eudiPID: TestIssuerEntry { eudi[0] }

    private static func eudi(_ id: String, _ name: String, _ configurationId: String, _ category: EUDITestMode.Category) -> TestIssuerEntry {
        TestIssuerEntry(
            id: "eudi-" + id, name: "EUDI reference issuer (SD-JWT)", credentialName: name,
            issuer: URL(string: "https://issuer.eudiw.dev")!, configurationId: configurationId, category: category)
    }

    private static func eudiMdoc(_ id: String, _ name: String, _ configurationId: String, _ category: EUDITestMode.Category) -> TestIssuerEntry {
        TestIssuerEntry(
            id: "eudi-mdoc-" + id, name: "EUDI reference issuer (mdoc)", credentialName: name,
            issuer: URL(string: "https://issuer.eudiw.dev")!, configurationId: configurationId, category: category)
    }

    static func available(isEnabled: (EUDITestMode.Category) -> Bool = { EUDITestMode.isEnabled($0) }) -> [TestIssuerEntry] {
        eudi.filter { isEnabled($0.category) }
    }
}
