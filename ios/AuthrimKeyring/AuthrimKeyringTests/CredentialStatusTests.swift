import CryptoKit
import Foundation
import Testing
@testable import AuthrimKeyring

/// The status list bits, the reference in a credential, what is stored with a credential and how a
/// revoked or suspended one is kept out of presentation requests. No network.
struct CredentialStatusTests {
    // MARK: Decoding

    @Test func twoBitEntriesRunFromTheLeastSignificantBits() throws {
        // 0b11_10_01_00: entries 0, 1, 2, 3 read from the low end of the byte.
        let bytes: [UInt8] = [0xE4]
        #expect(try (0..<4).map { try StatusListDecoder.entry(in: bytes, index: $0, bits: 2) } == [0, 1, 2, 3])
        #expect(StatusListFixture.packed([0: 0, 1: 1, 2: 2, 3: 3], bits: 2, capacity: 4) == [0xE4])
    }

    @Test func oneFourAndEightBitEntries() throws {
        // 0b0000_0101: entry 0 and 2 are set.
        #expect(try (0..<4).map { try StatusListDecoder.entry(in: [0x05], index: $0, bits: 1) } == [1, 0, 1, 0])
        #expect(try StatusListDecoder.entry(in: [0x05], index: 7, bits: 1) == 0)
        // 0x21: entry 0 is the low nibble.
        #expect(try StatusListDecoder.entry(in: [0x21], index: 0, bits: 4) == 1)
        #expect(try StatusListDecoder.entry(in: [0x21], index: 1, bits: 4) == 2)
        #expect(try StatusListDecoder.entry(in: [0x00, 0x7F], index: 1, bits: 8) == 0x7F)
    }

    @Test func entriesOutsideTheListAndBadBitsAreRefused() {
        #expect(throws: StatusListDecoder.Failure.self) { _ = try StatusListDecoder.entry(in: [0], index: 4, bits: 2) }
        #expect(throws: StatusListDecoder.Failure.self) { _ = try StatusListDecoder.entry(in: [0], index: 8, bits: 1) }
        #expect(throws: StatusListDecoder.Failure.self) { _ = try StatusListDecoder.entry(in: [0], index: -1, bits: 1) }
        #expect(throws: StatusListDecoder.Failure.self) { _ = try StatusListDecoder.entry(in: [0], index: 0, bits: 3) }
        #expect(throws: StatusListDecoder.Failure.self) { _ = try StatusListDecoder.entry(in: [0], index: 0, bits: 16) }
    }

    @Test func onlyZeroOneAndTwoAreValuesTheWalletActsOn() {
        #expect(StatusListDecoder.value(of: 0) == .valid)
        #expect(StatusListDecoder.value(of: 1) == .revoked)
        #expect(StatusListDecoder.value(of: 2) == .suspended)
        #expect(StatusListDecoder.value(of: 3) == nil)
        #expect(StatusListDecoder.value(of: 255) == nil)
    }

    @Test func decompressesTheServersZlibStream() throws {
        let entries = [0: 0, 5: 1, 6: 2, 4095: 1]
        let bytes = try StatusListDecoder.bytes(fromEncoded: StatusListFixture.lst(entries))
        #expect(bytes == StatusListFixture.packed(entries, bits: 2))
        #expect(try StatusListDecoder.entry(in: bytes, index: 5, bits: 2) == 1)
        #expect(try StatusListDecoder.entry(in: bytes, index: 6, bits: 2) == 2)
        #expect(try StatusListDecoder.entry(in: bytes, index: 4095, bits: 2) == 1)
    }

    @Test func refusesWhatIsNotAnIntactZlibStreamWithinTheLimit() throws {
        let packed = StatusListFixture.packed([1: 1], bits: 2)
        let good = StatusListFixture.zlib(packed)
        func decode(_ bytes: [UInt8], max: Int = StatusListDecoder.maxDecodedBytes) throws -> [UInt8] {
            try StatusListDecoder.bytes(fromEncoded: Base64URL.encode(Data(bytes)), maxDecoded: max)
        }
        #expect(try decode(good) == packed)
        // Too large once decompressed (and exactly at the limit is fine).
        #expect(throws: StatusListDecoder.Failure.self) { _ = try decode(good, max: packed.count - 1) }
        #expect(try decode(good, max: packed.count) == packed)
        // gzip, a damaged checksum, a truncated stream, raw bytes, a preset dictionary and not base64url.
        #expect(throws: StatusListDecoder.Failure.self) { _ = try decode([0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 3, 1, 2, 3, 4]) }
        var damaged = good
        damaged[damaged.count - 1] ^= 0xFF
        #expect(throws: StatusListDecoder.Failure.self) { _ = try decode(damaged) }
        #expect(throws: StatusListDecoder.Failure.self) { _ = try decode(Array(good.prefix(good.count - 8))) }
        #expect(throws: StatusListDecoder.Failure.self) { _ = try decode(packed) }
        #expect(throws: StatusListDecoder.Failure.self) { _ = try decode([0x78, 0xBB] + good.dropFirst(2)) }
        #expect(throws: StatusListDecoder.Failure.self) { _ = try StatusListDecoder.bytes(fromEncoded: "not base64url!") }
    }

    // MARK: Reference

    private func reference(_ credential: @autoclosure () throws -> StoredCredential) -> Result<StatusReference, CredentialStatusUnknownReason> {
        do { return .success(try StatusReference.of(try credential())) } catch let reason as CredentialStatusUnknownReason { return .failure(reason) } catch { return .failure(.badReference("other")) }
    }

    @Test func readsTheReferenceOfTheIssuerSignedJWT() throws {
        let result = reference(try StatusListFixture.credential(index: 42))
        #expect(try result.get() == StatusReference(index: 42, uri: URL(string: StatusListFixture.listURI)!))
    }

    @Test func aReferenceMustBeHTTPSOnTheIssuersOwnHost() throws {
        for uri in [
            "http://issuer.example.com/vci/status-lists/list-1", "https://other.example.com/s/1",
            "https://issuer.example.com:8443/s/1", "https://sub.issuer.example.com/s/1",
            "https://user@issuer.example.com/s/1", "https://issuer.example.com/s/1#frag", "https://issuer.example.com/s/1?c=1", "https://issuer.example.com/s/1?", "ftp://issuer.example.com/s",
        ] {
            guard case .failure(.badReference) = reference(try StatusListFixture.credential(index: 1, uri: uri)) else {
                Issue.record("accepted \(uri)"); continue
            }
        }
        // The default port written out and a different letter case are the same host.
        #expect(throws: Never.self) { _ = try self.reference(try StatusListFixture.credential(index: 1, uri: "https://ISSUER.example.com:443/s/1")).get() }
    }

    @Test func aMalformedReferenceIsRefusedAndNoReferenceIsNoReference() throws {
        let uri = StatusListFixture.listURI
        for idx: Any in [-1, 1.5, true, "3", 1 << 40] {
            guard case .failure(.badReference) = reference(try StatusListFixture.credential(
                index: 0, status: ["status_list": ["idx": idx, "uri": uri]])) else { Issue.record("accepted idx \(idx)"); continue }
        }
        guard case .failure(.badReference) = reference(try StatusListFixture.credential(index: 0, status: ["status_list": ["idx": 1]])) else {
            Issue.record("accepted a reference without uri"); return
        }
        guard case .failure(.noReference) = reference(try StatusListFixture.credential(index: 0, status: ["other": 1])) else {
            Issue.record("a status without status_list is not a reference"); return
        }
        // A credential whose signed issuer is not the one it is stored under.
        guard case .failure(.badReference) = reference(try StatusListFixture.credential(
            index: 1, signedIssuer: "https://other.example.com")) else {
            Issue.record("accepted a reference of another signed issuer"); return
        }
        // An issuer with a path keeps the host rule: the list is on the same host.
        let tenant = URL(string: "https://issuer.example.com/tenant")!
        #expect(throws: Never.self) { _ = try self.reference(try StatusListFixture.credential(index: 1, issuer: tenant)).get() }
    }

    // MARK: Stored with the credential

    @Test func anItemSavedByAnOlderBuildStillDecodesWithoutAStatus() throws {
        let stored = try StatusListFixture.credential(index: 1)
        var object = try #require(try JSONSerialization.jsonObject(with: JSONEncoder().encode(stored)) as? [String: Any])
        #expect(object["statusCheck"] == nil)
        object["statusCheck"] = nil
        let decoded = try JSONDecoder().decode(StoredCredential.self, from: JSONSerialization.data(withJSONObject: object))
        #expect(decoded == stored && decoded.statusCheck == nil && !decoded.isBlockedByIssuer)
    }

    @Test func theLastVerifiedStatusSurvivesEncoding() throws {
        let record = CredentialStatusRecord(
            value: .suspended, checkedAt: Date(timeIntervalSince1970: 1_800_000_000),
            listIssuedAt: Date(timeIntervalSince1970: 1_799_999_000))
        let stored = try StatusListFixture.credential(index: 1, statusCheck: record)
        let decoded = try JSONDecoder().decode(StoredCredential.self, from: JSONEncoder().encode(stored))
        #expect(decoded.statusCheck == record && decoded.isBlockedByIssuer)
        #expect(!record.isStale(now: record.checkedAt.addingTimeInterval(3_600)))
        #expect(record.isStale(now: record.checkedAt.addingTimeInterval(CredentialStatusRecord.staleAfter + 1)))
    }

    @Test func aStoredStatusIsNotLostWhenTheKeychainStoreReadsItBack() throws {
        let service = "com.authrim.keyring.vc.test." + UUID().uuidString
        let store = KeychainCredentialStore(service: service, deleteKey: { _ in })
        let record = CredentialStatusRecord(value: .revoked, checkedAt: .now, listIssuedAt: .now)
        let stored = try StatusListFixture.credential(index: 1, statusCheck: record)
        try store.save(stored)
        defer { try? store.delete(stored) }
        let loaded = try #require(try store.loadAll().first)
        #expect(loaded.statusCheck?.value == .revoked)
        // Saving the same id again replaces it.
        var valid = loaded
        valid.statusCheck = CredentialStatusRecord(value: .valid, checkedAt: .now, listIssuedAt: .now)
        try store.save(valid)
        #expect(try store.loadAll().map(\.statusCheck?.value) == [.valid])
    }
}

// MARK: Presentation requests

/// A credential its issuer revoked or suspended is not offered; an unknown status is.
extension StubbedNetworkTests.WalletPresentationTests {
    private func withStatus(_ value: CredentialStatusValue?, issuedAt: Date? = nil, keyTag: String? = nil) -> StoredCredential {
        var copy = credential
        copy.statusCheck = value.map { CredentialStatusRecord(value: $0, checkedAt: now, listIssuedAt: now) }
        if let keyTag { copy = StoredCredential(
            id: UUID(), issuer: copy.issuer, issuerDisplayName: nil, credentialConfigurationId: copy.credentialConfigurationId,
            vct: copy.vct, credentialName: copy.credentialName, claims: [:], issuedAt: issuedAt ?? copy.issuedAt,
            expiresAt: copy.expiresAt, keyTag: keyTag, confirmationCode: "ABCD-EFGH", sdJwt: copy.sdJwt, statusCheck: copy.statusCheck) }
        return copy
    }

    private func validate(_ credentials: [StoredCredential]) throws -> PresentationRequest {
        let link = try PresentationLink(Self.link)
        return try PresentationRequestValidator.validate(payload: payload(), link: link, credentials: credentials, now: now)
    }

    @Test func aRevokedOrSuspendedCredentialIsNotOfferedForPresentation() throws {
        #expect(throws: WalletError.credentialStatus(.revoked)) { _ = try self.validate([self.withStatus(.revoked)]) }
        #expect(throws: WalletError.credentialStatus(.suspended)) { _ = try self.validate([self.withStatus(.suspended)]) }
        // Valid and unknown keep working as before.
        #expect(try validate([withStatus(.valid)]).candidates.count == 1)
        #expect(try validate([withStatus(nil)]).candidates.count == 1)
    }

    @Test func aBlockedCredentialIsLeftOutWhenAnotherOneAnswers() throws {
        let revoked = withStatus(.revoked, issuedAt: now, keyTag: "newer-key")
        let usable = withStatus(nil, issuedAt: now.addingTimeInterval(-7_200), keyTag: "older-key")
        let request = try validate([revoked, usable])
        #expect(request.credential.id == usable.id && request.candidates.map(\.id) == [usable.id])
        #expect(!request.candidates.contains { $0.id == revoked.id })
    }

    @Test func anExpiredCredentialIsNotTheReasonForARevokedError() throws {
        var expired = withStatus(nil)
        expired = StoredCredential(
            id: UUID(), issuer: expired.issuer, issuerDisplayName: nil, credentialConfigurationId: "x", vct: expired.vct,
            credentialName: "x", claims: [:], issuedAt: now, expiresAt: now.addingTimeInterval(-1), keyTag: "k",
            confirmationCode: "ABCD-EFGH", sdJwt: expired.sdJwt)
        #expect(throws: WalletError.noMatchingCredential) { _ = try self.validate([expired]) }
    }
}
