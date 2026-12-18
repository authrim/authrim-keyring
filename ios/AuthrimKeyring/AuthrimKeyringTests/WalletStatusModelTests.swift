import Foundation
import Testing
@testable import AuthrimKeyring

/// What the wallet does with the checker's answers: it keeps the last verified one with the
/// credential, never lets a failed check change or remove anything, and refreshes at most once per ttl.
extension StubbedNetworkTests {
@Suite(.serialized)
struct WalletStatusModelTests {
    let clock = Box(Date())

    init() { StubURLProtocol.reset() }

    private func model(_ credentials: [StoredCredential], store: MemoryStore) -> WalletModel {
        store.items = credentials
        let clock = clock
        let checker = CredentialStatusChecker(
            http: WalletHTTP(protocolClasses: [StubURLProtocol.self]), trust: StatusListFixture.trust, now: { clock.value })
        let model = WalletModel(issuance: PreviewIssuance(preview: .success, issue: .success), store: store, statusChecker: checker)
        model.load()
        return model
    }

    private func waitUntil(_ condition: () -> Bool) async {
        for _ in 0..<200 where !condition() { try? await Task.sleep(for: .milliseconds(25)) }
    }

    @Test func loadingTheListChecksInTheBackgroundAndKeepsTheAnswer() async throws {
        StatusListFixture.serve(try StatusListFixture.token(.init(now: clock.value, entries: [1: 1, 2: 2])))
        let revoked = try StatusListFixture.credential(index: 1)
        let suspended = try StatusListFixture.credential(index: 2)
        let valid = try StatusListFixture.credential(index: 3)
        let store = MemoryStore()
        let model = model([revoked, suspended, valid], store: store)
        // The list is on screen before any answer.
        #expect(model.credentials.count == 3 && model.credentials.allSatisfy { $0.statusCheck == nil })
        await waitUntil { model.credentials.allSatisfy { $0.statusCheck != nil } }
        func status(_ id: UUID) -> CredentialStatusValue? { model.credentials.first { $0.id == id }?.statusCheck?.value }
        #expect(status(revoked.id) == .revoked && status(suspended.id) == .suspended && status(valid.id) == .valid)
        // It is stored with the credential, so it is there after a restart.
        #expect(store.items.first { $0.id == revoked.id }?.statusCheck?.value == .revoked)
        #expect(store.items.count == 3)
    }

    @Test func anIdentityCredentialTheIssuerReplacedIsRemovedAfterIssuance() async throws {
        let vct = IdentityCredential.vct
        let valid = CredentialStatusRecord(value: .valid, checkedAt: clock.value, listIssuedAt: clock.value.addingTimeInterval(-7_200))
        let known = CredentialStatusRecord(value: .revoked, checkedAt: clock.value, listIssuedAt: clock.value.addingTimeInterval(-7_200))
        let earlier = clock.value.addingTimeInterval(-3_600)
        // Replaced now (a changed date of birth, so the claims do not match the new one).
        let replaced = try StatusListFixture.credential(index: 1, vct: vct, statusCheck: valid, issuedAt: earlier)
        // Another person's, still valid; one already known to be revoked; one of another type.
        let other = try StatusListFixture.credential(index: 2, vct: vct, statusCheck: valid, issuedAt: earlier)
        let alreadyRevoked = try StatusListFixture.credential(index: 3, vct: vct, statusCheck: known, issuedAt: earlier)
        let otherType = try StatusListFixture.credential(index: 4, vct: "https://authrim.com/credentials/admin/v1", statusCheck: valid, issuedAt: earlier)
        let new = try StatusListFixture.credential(index: 5, vct: vct, issuedAt: clock.value)
        StatusListFixture.serve(try StatusListFixture.token(.init(now: clock.value, entries: [1: 1, 3: 1, 4: 1])))
        let store = MemoryStore()
        let model = model([replaced, other, alreadyRevoked, otherType, new], store: store)
        await model.removeIdentityCredentialsReplaced(by: [new], among: [replaced, other, alreadyRevoked, otherType])
        let left = Set(store.items.map(\.id))
        #expect(left == [other.id, alreadyRevoked.id, otherType.id, new.id])
        #expect(Set(model.credentials.map(\.id)) == left)
    }

    @Test func nothingIsRemovedAfterIssuanceWhenTheListCannotBeRead() async throws {
        let vct = IdentityCredential.vct
        let valid = CredentialStatusRecord(value: .valid, checkedAt: clock.value, listIssuedAt: clock.value)
        let old = try StatusListFixture.credential(index: 1, vct: vct, statusCheck: valid, issuedAt: clock.value.addingTimeInterval(-3_600))
        let new = try StatusListFixture.credential(index: 5, vct: vct, issuedAt: clock.value)
        StubURLProtocol.on("GET", StatusListFixture.listURI) { _ in .init(status: 500) }
        let store = MemoryStore()
        let model = model([old, new], store: store)
        await model.removeIdentityCredentialsReplaced(by: [new], among: [old])
        #expect(store.items.count == 2 && model.credentials.count == 2)
    }

    @Test func aFailedCheckChangesNothingAndDeletesNothing() async throws {
        let record = CredentialStatusRecord(value: .valid, checkedAt: clock.value.addingTimeInterval(-7_200), listIssuedAt: clock.value.addingTimeInterval(-7_200))
        let credential = try StatusListFixture.credential(index: 1, statusCheck: record)
        let store = MemoryStore()
        StubURLProtocol.on("GET", StatusListFixture.listURI) { _ in .init(status: 500) }
        let model = model([credential], store: store)
        await waitUntil { model.statusFailures[credential.id] != nil }
        #expect(model.statusFailures[credential.id] != nil)
        #expect(model.credentials == [credential] && store.items == [credential])
        #expect(!model.credentials[0].isBlockedByIssuer)
    }

    @Test func aFailureShowsTheQuietNoteOnlyWhileTheLastAnswerIsOld() async throws {
        let fresh = CredentialStatusRecord(value: .valid, checkedAt: clock.value.addingTimeInterval(-3_600), listIssuedAt: clock.value)
        let old = CredentialStatusRecord(value: .valid, checkedAt: clock.value.addingTimeInterval(-2 * 86_400), listIssuedAt: clock.value)
        let a = try StatusListFixture.credential(index: 1, statusCheck: fresh)
        let b = try StatusListFixture.credential(index: 2, statusCheck: old)
        let c = try StatusListFixture.credential(index: 3)
        StubURLProtocol.on("GET", StatusListFixture.listURI) { _ in .init(status: 500) }
        let model = model([a, b, c], store: MemoryStore())
        await waitUntil { model.statusFailures.count == 3 }
        #expect(!model.statusCouldNotBeChecked(a, now: clock.value))
        #expect(model.statusCouldNotBeChecked(b, now: clock.value))
        #expect(model.statusCouldNotBeChecked(c, now: clock.value))
        // A credential that has no list is not "unchecked": nothing is shown for it.
        let plain = try StatusListFixture.credential(index: 0, status: NSNull())
        model.applyStatuses([plain.id: .unknown(.noReference)], now: clock.value)
        #expect(!model.statusCouldNotBeChecked(plain, now: clock.value))
    }

    @Test func anOlderListNeverTurnsALaterAnswerBack() throws {
        let newer = CredentialStatusRecord(value: .revoked, checkedAt: clock.value, listIssuedAt: clock.value)
        let credential = try StatusListFixture.credential(index: 1, statusCheck: newer)
        let store = MemoryStore()
        let model = model([credential], store: store)
        model.applyStatuses([credential.id: .known(.valid, listIssuedAt: clock.value.addingTimeInterval(-600))], now: clock.value)
        #expect(model.credentials[0].statusCheck?.value == .revoked)
        model.applyStatuses([credential.id: .known(.valid, listIssuedAt: clock.value.addingTimeInterval(600))], now: clock.value)
        #expect(model.credentials[0].statusCheck?.value == .valid)
    }

    @Test func anAnswerForARemovedCredentialIsDropped() throws {
        // A recent answer, so loading starts no background check that could outlive the test.
        let recent = CredentialStatusRecord(value: .valid, checkedAt: clock.value, listIssuedAt: clock.value)
        let credential = try StatusListFixture.credential(index: 1, statusCheck: recent)
        let store = MemoryStore()
        let model = model([credential], store: store)
        model.remove(credential)
        model.applyStatuses([credential.id: .known(.revoked, listIssuedAt: clock.value)], now: clock.value)
        #expect(model.credentials.isEmpty && store.items.isEmpty)
    }

    @Test func aRecentAnswerIsNotAskedAgainAndAnExpiredCredentialIsNeverChecked() async throws {
        StatusListFixture.serve(try StatusListFixture.token(.init(now: clock.value, entries: [1: 1])))
        let recent = CredentialStatusRecord(value: .valid, checkedAt: clock.value.addingTimeInterval(-10), listIssuedAt: clock.value)
        var expired = try StatusListFixture.credential(index: 1)
        expired = StoredCredential(
            id: expired.id, issuer: expired.issuer, issuerDisplayName: nil, credentialConfigurationId: "x", vct: expired.vct,
            credentialName: "x", claims: [:], issuedAt: .now, expiresAt: .now.addingTimeInterval(-1), keyTag: "k",
            confirmationCode: "ABCD-EFGH", sdJwt: expired.sdJwt)
        let fresh = try StatusListFixture.credential(index: 1, statusCheck: recent)
        _ = model([expired, fresh], store: MemoryStore())
        try await Task.sleep(for: .milliseconds(300))
        #expect(StubURLProtocol.requests(to: StatusListFixture.listURI).isEmpty)
    }

    @Test func confirmingFromAStaleCopyKeepsTheStatusAnswer() throws {
        let record = CredentialStatusRecord(value: .revoked, checkedAt: clock.value, listIssuedAt: clock.value)
        let stale = try StatusListFixture.credential(index: 1)
        var current = stale
        current.statusCheck = record
        let store = MemoryStore()
        let model = model([current], store: store)
        #expect(model.confirm(stale))
        #expect(model.credentials[0].statusCheck == record && model.credentials[0].confirmedAt != nil)
        #expect(store.items[0].statusCheck == record && store.items[0].confirmedAt != nil)
        // A credential the list does not hold yet is saved as given.
        let other = try StatusListFixture.credential(index: 2, statusCheck: record)
        #expect(model.confirm(other) && store.items.count == 2)
    }

    @Test func anAnswerOlderThanTheGuardIsHandedToTheChecker() async throws {
        StatusListFixture.serve(try StatusListFixture.token(.init(now: clock.value, entries: [1: 1])))
        let old = CredentialStatusRecord(value: .valid, checkedAt: clock.value.addingTimeInterval(-120), listIssuedAt: clock.value.addingTimeInterval(-3_600))
        let credential = try StatusListFixture.credential(index: 1, statusCheck: old)
        let model = model([credential], store: MemoryStore())
        await waitUntil { model.credentials[0].statusCheck?.value == .revoked }
        #expect(model.credentials[0].statusCheck?.value == .revoked)
    }

    @Test func openingTheDetailChecksOnlyThatCredentialAndSharesTheList() async throws {
        StatusListFixture.serve(try StatusListFixture.token(.init(now: clock.value, entries: [1: 1, 2: 2])))
        let a = try StatusListFixture.credential(index: 1)
        let b = try StatusListFixture.credential(index: 2)
        let model = model([a, b], store: MemoryStore())
        await waitUntil { model.credentials.allSatisfy { $0.statusCheck != nil } }
        model.refreshStatuses(only: a.id, now: clock.value.addingTimeInterval(400))
        try await Task.sleep(for: .milliseconds(300))
        // Past the recheck interval for the detail, but the list's ttl has not run out in the checker.
        #expect(StubURLProtocol.requests(to: StatusListFixture.listURI).count == 1)
    }

    @Test func aBlockedCredentialIsNotAnAnswerForASignIn() throws {
        var revoked = try StatusListFixture.credential(index: 1)
        revoked.statusCheck = CredentialStatusRecord(value: .revoked, checkedAt: clock.value, listIssuedAt: clock.value)
        let model = model([revoked], store: MemoryStore())
        #expect(model.blockingError(for: revoked) == .credentialStatus(.revoked))
        var stale = revoked
        stale.statusCheck = nil
        #expect(model.blockingError(for: stale) == .credentialStatus(.revoked), "the stored state decides, not the copy of a request")
        let unknown = try StatusListFixture.credential(index: 2)
        #expect(model.blockingError(for: unknown) == nil)
    }
}
}
