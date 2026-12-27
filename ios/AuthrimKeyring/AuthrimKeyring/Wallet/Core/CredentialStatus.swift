import Foundation

/// What an issuer's Token Status List says about one credential (IETF draft-ietf-oauth-status-list,
/// values 0, 1 and 2). Anything else in the list is not a value this wallet acts on.
nonisolated enum CredentialStatusValue: String, Codable, Sendable, Hashable {
    case valid
    /// Status "invalid" (1): the issuer revoked the credential.
    case revoked
    /// Status 2: the issuer suspended the credential for now.
    case suspended

    /// Revoked and suspended credentials are not offered for presentation or sign-in.
    var blocksUse: Bool { self != .valid }
}

/// The last status a verified list gave, kept with the stored credential. Only a verified list writes
/// one, so a failed check never changes it.
nonisolated struct CredentialStatusRecord: Codable, Sendable, Hashable {
    let value: CredentialStatusValue
    /// When the wallet read the list that said so.
    let checkedAt: Date
    /// The `iat` of that list's token: an older token never replaces a newer answer.
    let listIssuedAt: Date

    /// Beyond this age without a new check, the detail view says the status could not be checked.
    static let staleAfter: TimeInterval = 24 * 3600
    /// A record is rewritten to the Keychain at most this often while its value stays the same.
    static let rewriteAfter: TimeInterval = 3600

    func isStale(now: Date) -> Bool { now.timeIntervalSince(checkedAt) > Self.staleAfter }
}

/// Why a credential's status is not known right now. Kept for support; not shown prominently.
nonisolated enum CredentialStatusUnknownReason: Sendable, Equatable {
    /// The credential carries no status reference.
    case noReference
    /// The reference is malformed, or not an https address on the issuer's own host.
    case badReference(String)
    /// The list could not be fetched.
    case fetchFailed(String)
    /// The list was fetched but is not trustworthy or not readable.
    case invalidList(String)
    /// The list has no usable entry for this credential.
    case noEntry(String)

    /// Whether the check was attempted and failed, so the person may be told it could not be checked.
    var isFailure: Bool {
        switch self {
        case .fetchFailed, .invalidList, .noEntry: true
        case .noReference, .badReference: false
        }
    }

    var detail: String {
        switch self {
        case .noReference: "no status reference"
        case .badReference(let text), .fetchFailed(let text), .invalidList(let text), .noEntry(let text): text
        }
    }
}

nonisolated enum CredentialStatusOutcome: Sendable, Equatable {
    /// A verified list's answer, with the `iat` of its token.
    case known(CredentialStatusValue, listIssuedAt: Date)
    case unknown(CredentialStatusUnknownReason)
}

extension StoredCredential {
    /// The issuer said, in a verified list, that this credential must not be used.
    var isBlockedByIssuer: Bool { statusCheck?.value.blocksUse == true }
}

extension WalletError {
    /// The error for a request whose only matches the issuer has revoked or suspended: the newest one decides.
    static func blocked(_ credentials: [StoredCredential]) -> WalletError? {
        let blocked = credentials.filter(\.isBlockedByIssuer).sorted { $0.issuedAt > $1.issuedAt }
        guard let value = blocked.first?.statusCheck?.value else { return nil }
        return .credentialStatus(value)
    }
}
