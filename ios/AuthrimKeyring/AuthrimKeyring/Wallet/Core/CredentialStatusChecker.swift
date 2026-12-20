import Foundation

/// Reads issuers' Token Status Lists and says what each credential's entry is. It never uses a holder
/// key, never throws and never changes a credential: a failure gives `unknown`, and only a verified
/// list gives revoked, suspended or valid.
///
/// One fetch serves every credential on the same list, and a list is fetched at most once per its
/// `ttl` (a failed fetch waits as long). The request goes to the credential issuer's own host, with no
/// cookies and nothing that names the credential: the entry index stays on the device.
nonisolated final class CredentialStatusChecker: Sendable {
    /// How long a failed fetch of a list is not repeated.
    static let failureBackoff: TimeInterval = StatusListTokenVerifier.defaultTTL
    static let maxListBytes = 512 * 1024

    private let http: WalletHTTP
    private let trust: (any IssuerCertificateTrustSource)?
    private let now: @Sendable () -> Date
    private let lists = StatusListCache()

    init(
        http: WalletHTTP = WalletHTTP(), trust: (any IssuerCertificateTrustSource)? = nil,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.http = http
        self.trust = trust
        self.now = now
    }

    /// `refetching` reads each list again even inside its refresh interval. It is for the one moment
    /// the wallet knows a list just changed (the issuer replaced a credential while issuing a new
    /// one), which a person starts, so an issuer still cannot make the wallet poll.
    /// `@concurrent`: the fetch, certificate checks and decompression stay off the main actor.
    @concurrent
    func check(_ credentials: [StoredCredential], refetching: Bool = false) async -> [UUID: CredentialStatusOutcome] {
        var outcomes: [UUID: CredentialStatusOutcome] = [:]
        var pending: [ListKey: [(credential: StoredCredential, reference: StatusReference)]] = [:]
        for credential in credentials {
            do {
                let reference = try StatusReference.of(credential)
                let key = ListKey(
                    uri: reference.uri, issuer: credential.issuer, vct: credential.vct,
                    isMdoc: credential.isMdoc)
                pending[key, default: []].append((credential, reference))
            } catch let reason as CredentialStatusUnknownReason {
                outcomes[credential.id] = .unknown(reason)
            } catch {
                outcomes[credential.id] = .unknown(.badReference("the reference cannot be read"))
            }
        }
        for (key, members) in pending {
            let result = await lists.list(for: key, now: now(), refetching: refetching) { await self.load(key) }
            for member in members {
                outcomes[member.credential.id] = Self.outcome(of: result, index: member.reference.index)
            }
        }
        return outcomes
    }

    static func outcome(of result: Result<VerifiedStatusList, CredentialStatusUnknownReason>, index: Int) -> CredentialStatusOutcome {
        switch result {
        case .failure(let reason):
            return .unknown(reason)
        case .success(let list):
            do {
                let entry = try StatusListDecoder.entry(in: list.bytes, index: index, bits: list.bits)
                guard let value = StatusListDecoder.value(of: entry) else {
                    return .unknown(.noEntry("the entry holds a value Keyring does not act on"))
                }
                return .known(value, listIssuedAt: list.issuedAt)
            } catch let failure as StatusListDecoder.Failure {
                return .unknown(.noEntry(failure.reason))
            } catch {
                return .unknown(.noEntry("the entry cannot be read"))
            }
        }
    }

    private func load(_ key: ListKey) async -> Result<VerifiedStatusList, CredentialStatusUnknownReason> {
        let rawData: Data
        do {
            let accept = key.isMdoc
                ? "application/statuslist+cwt, application/statuslist+jwt"
                : "application/statuslist+jwt"
            let response = try await http.send(
                key.uri, headers: ["Accept": accept], maxBytes: Self.maxListBytes,
                origin: key.issuer, idempotentRead: true)
            guard response.status == 200 else {
                return .failure(.fetchFailed("HTTP \(response.status) from the status list"))
            }
            rawData = response.data
        } catch {
            return .failure(.fetchFailed("the status list could not be fetched"))
        }
        do {
            if key.isMdoc {
                guard let trust, trust.supportsMdoc(issuer: key.issuer, docType: key.vct) else {
                    return .failure(.invalidList("no mdoc certificate trust policy is configured"))
                }
                let trimmed = String(data: rawData, encoding: .utf8)?
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                if let trimmed, trimmed.split(separator: ".").count == 3 {
                    return .success(try await StatusListTokenVerifier.verify(
                        token: trimmed, uri: key.uri, issuer: key.issuer, vct: key.vct,
                        trust: trust, http: http, now: now(),
                        requireCertificateTrust: true, allowOptionalIssAndExp: true))
                }
                return .success(try await StatusListTokenVerifier.verifyCWT(
                    data: rawData, uri: key.uri, issuer: key.issuer, vct: key.vct,
                    trust: trust, now: now()))
            }
            guard let text = String(data: rawData, encoding: .utf8) else {
                return .failure(.fetchFailed("status list response is not UTF-8"))
            }
            let token = text.trimmingCharacters(in: .whitespacesAndNewlines)
            return .success(try await StatusListTokenVerifier.verify(
                token: token, uri: key.uri, issuer: key.issuer, vct: key.vct, trust: trust, http: http, now: now()))
        } catch let reason as CredentialStatusUnknownReason {
            return .failure(reason)
        } catch {
            return .failure(.invalidList("the token could not be verified"))
        }
    }
}

/// One list as one credential type's verification sees it.
nonisolated struct ListKey: Hashable, Sendable {
    let uri: URL
    let issuer: URL
    let vct: String
    let isMdoc: Bool

    init(uri: URL, issuer: URL, vct: String, isMdoc: Bool = false) {
        self.uri = uri
        self.issuer = issuer
        self.vct = vct
        self.isMdoc = isMdoc
    }
}

/// The verified lists in memory, and the fetches under way, so concurrent refreshes share one request.
private actor StatusListCache {
    private struct Entry {
        let result: Result<VerifiedStatusList, CredentialStatusUnknownReason>
        let nextFetch: Date
    }

    private var entries: [ListKey: Entry] = [:]
    private var inFlight: [ListKey: Task<Result<VerifiedStatusList, CredentialStatusUnknownReason>, Never>] = [:]

    func list(
        for key: ListKey, now: Date, refetching: Bool = false,
        load: @escaping @Sendable () async -> Result<VerifiedStatusList, CredentialStatusUnknownReason>
    ) async -> Result<VerifiedStatusList, CredentialStatusUnknownReason> {
        if !refetching, let entry = entries[key], now < entry.nextFetch {
            // A list past its own expiry is no longer believed, even inside the refresh interval.
            if case .success(let list) = entry.result, list.expiresAt <= now {
                return .failure(.invalidList("the cached list has expired"))
            }
            return entry.result
        }
        if let task = inFlight[key] { return await task.value }
        let task = Task { await load() }
        inFlight[key] = task
        let result = await task.value
        inFlight[key] = nil
        let next: Date
        switch result {
        case .success(let list):
            // Sooner than the ttl when the token expires first, but never more often than the floor:
            // an issuer cannot make the wallet poll by sending short-lived tokens.
            next = max(
                now.addingTimeInterval(StatusListTokenVerifier.minTTL),
                min(now.addingTimeInterval(list.ttl), list.expiresAt))
        case .failure: next = now.addingTimeInterval(CredentialStatusChecker.failureBackoff)
        }
        entries[key] = Entry(result: result, nextFetch: next)
        return result
    }
}
