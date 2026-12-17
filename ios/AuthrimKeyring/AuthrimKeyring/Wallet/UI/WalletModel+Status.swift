import Foundation

/// Checking whether issuers revoked or suspended the credentials on this device. It runs in the
/// background, never asks for Face ID (no holder key is used) and never removes anything.
extension WalletModel {
    /// A cheap guard only: a credential read less than this long ago is not handed to the checker. It is
    /// the shortest refresh interval the checker ever uses, so it never delays the checker's own schedule
    /// (which keeps each list's ttl and expiry).
    static let statusRecheckInterval: TimeInterval = StatusListTokenVerifier.minTTL

    /// Starts a check of the credentials that need one (all, or just `id`) and returns at once. Called
    /// when the credential list loads and when a credential's detail opens; the checker fetches a list
    /// at most once per its `ttl`, so repeated calls cost nothing.
    func refreshStatuses(only id: UUID? = nil, now: Date = .now) {
        guard let statusChecker else { return }
        let targets = credentials.filter { credential in
            (id == nil || credential.id == id) && needsStatusCheck(credential, now: now)
        }
        guard !targets.isEmpty else { return }
        Task { [weak self] in
            let outcomes = await statusChecker.check(targets)
            self?.applyStatuses(outcomes)
        }
    }

    private func needsStatusCheck(_ credential: StoredCredential, now: Date) -> Bool {
        guard !credential.isExpired else { return false }
        guard let record = credential.statusCheck else { return true }
        return now.timeIntervalSince(record.checkedAt) >= Self.statusRecheckInterval
    }

    /// Takes the answers in. Each credential is looked up again: it may have been removed or changed
    /// while the lists were read. An unknown answer changes nothing but the note.
    func applyStatuses(_ outcomes: [UUID: CredentialStatusOutcome], now: Date = .now) {
        for (id, outcome) in outcomes {
            guard let index = credentials.firstIndex(where: { $0.id == id }) else { continue }
            switch outcome {
            case .unknown(let reason):
                statusFailures[id] = reason.isFailure ? reason : nil
            case .known(let value, let listIssuedAt):
                statusFailures[id] = nil
                let old = credentials[index].statusCheck
                // A token older than the one already believed (a stale cache) never turns the answer back.
                if let old, listIssuedAt < old.listIssuedAt { continue }
                var updated = credentials[index]
                updated.statusCheck = CredentialStatusRecord(value: value, checkedAt: now, listIssuedAt: listIssuedAt)
                let rewrite = old.map { $0.value != value || now.timeIntervalSince($0.checkedAt) >= CredentialStatusRecord.rewriteAfter } ?? true
                // A failed save loses only the memory of the answer across a restart.
                if rewrite { try? store.save(updated) }
                replaceInMemory(updated)
            }
        }
    }

    /// The quiet note of the detail view: the status of a credential that has a list could not be
    /// read, and the last answer (if any) is old.
    func statusCouldNotBeChecked(_ credential: StoredCredential, now: Date = .now) -> Bool {
        guard statusFailures[credential.id] != nil, !credential.isBlockedByIssuer else { return false }
        return credential.statusCheck?.isStale(now: now) ?? true
    }

    /// An answer is not sent with a credential that a status check has blocked since the request was
    /// shown. Nil when the credential may be used (an unknown status included).
    func blockingError(for credential: StoredCredential) -> WalletError? {
        let current = credentials.first { $0.id == credential.id } ?? credential
        return current.statusCheck.map(\.value).flatMap { $0.blocksUse ? WalletError.credentialStatus($0) : nil }
    }
}
