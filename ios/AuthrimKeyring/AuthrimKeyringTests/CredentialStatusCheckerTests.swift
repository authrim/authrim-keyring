import CryptoKit
import Foundation
import Testing
@testable import AuthrimKeyring

/// Reading and verifying the issuer's status list, with the network stubbed and real signatures and
/// certificates (the test Authrim PKI). A failure is always "unknown", never "revoked".
extension StubbedNetworkTests {
@Suite(.serialized)
struct CredentialStatusCheckerTests {
    let clock = Box(Date())

    init() { StubURLProtocol.reset() }

    private func checker(trust: (any IssuerCertificateTrustSource)? = StatusListFixture.trust) -> CredentialStatusChecker {
        let clock = clock
        return CredentialStatusChecker(
            http: WalletHTTP(protocolClasses: [StubURLProtocol.self]), trust: trust, now: { clock.value })
    }

    private func options(_ entries: [Int: Int] = [1: 1, 2: 2, 3: 0]) -> StatusListFixture.Options {
        StatusListFixture.Options(now: clock.value, entries: entries)
    }

    private func outcome(_ credential: StoredCredential, using checker: CredentialStatusChecker? = nil) async -> CredentialStatusOutcome {
        let result = await (checker ?? self.checker()).check([credential])
        return result[credential.id] ?? .unknown(.noReference)
    }

    private func isUnknown(_ outcome: CredentialStatusOutcome) -> Bool {
        if case .unknown = outcome { true } else { false }
    }

    private var listIssuedAt: Date { Date(timeIntervalSince1970: options().iat.timeIntervalSince1970.rounded(.down)) }

    // MARK: Verified answers

    @Test func aVerifiedListSaysRevokedSuspendedOrValid() async throws {
        StatusListFixture.serve(try StatusListFixture.token(options()))
        #expect(await outcome(try StatusListFixture.credential(index: 1)) == .known(.revoked, listIssuedAt: listIssuedAt))
        #expect(await outcome(try StatusListFixture.credential(index: 2)) == .known(.suspended, listIssuedAt: listIssuedAt))
        #expect(await outcome(try StatusListFixture.credential(index: 3)) == .known(.valid, listIssuedAt: listIssuedAt))
        #expect(await outcome(try StatusListFixture.credential(index: 4)) == .known(.valid, listIssuedAt: listIssuedAt))
    }

    @Test func theRequestCarriesNothingThatNamesTheCredential() async throws {
        StatusListFixture.serve(try StatusListFixture.token(options()))
        _ = await outcome(try StatusListFixture.credential(index: 1))
        let request = try #require(StubURLProtocol.requests(to: StatusListFixture.listURI).first)
        #expect(request.url?.query == nil && request.httpMethod == "GET" && request.httpBody == nil)
        #expect(request.value(forHTTPHeaderField: "Cookie") == nil && request.value(forHTTPHeaderField: "Authorization") == nil)
        #expect(request.value(forHTTPHeaderField: "Accept") == "application/statuslist+jwt")
        #expect(StubURLProtocol.seen.allSatisfy { $0.url?.host == StatusListFixture.host })
    }

    @Test func aListWithoutTtlIsReadWithTheDefaultInterval() async throws {
        var o = options()
        o.ttl = nil
        StatusListFixture.serve(try StatusListFixture.token(o))
        #expect(await outcome(try StatusListFixture.credential(index: 1)) == .known(.revoked, listIssuedAt: listIssuedAt))
    }

    // MARK: Failures are unknown, never revoked

    /// Each list below says "revoked" for index 1, and each one fails a check, so it must give unknown.
    @Test func aListThatFailsAnyCheckIsUnknownEvenWhenItSaysRevoked() async throws {
        let now = clock.value
        let otherKey = P256.Signing.PrivateKey()
        let mutations: [(String, (inout StatusListFixture.Options) -> Void)] = [
            ("wrong sub", { $0.sub = "https://issuer.example.com/vci/status-lists/other" }),
            ("wrong iss", { $0.iss = "https://other.example.com" }),
            ("expired", { $0.exp = now.addingTimeInterval(-10); $0.iat = now.addingTimeInterval(-3_600) }),
            ("exp before iat", { $0.exp = now.addingTimeInterval(-120) }),
            ("iat in the future", { $0.iat = now.addingTimeInterval(3_600) }),
            ("bad typ", { $0.typ = "JWT" }),
            ("signed by another key", { $0.signer = otherKey }),
            ("no x5c", { $0.x5c = nil }),
            ("chain without the intermediate", { $0.x5c = [AuthrimPKIFixture.leaf] }),
            ("chain of the wrong certificates", { $0.x5c = [AuthrimPKIFixture.issuingCA, AuthrimPKIFixture.root] }),
            ("nbf in the future", { $0.nbf = now.addingTimeInterval(3_600) }),
            ("bad ttl", { $0.ttl = 0 }),
            ("bad bits", { $0.bits = 3 }),
            ("not zlib", { $0.lst = Base64URL.encode(Data([1, 2, 3, 4, 5, 6, 7, 8])) }),
        ]
        for (name, change) in mutations {
            StubURLProtocol.reset()
            var o = options([1: 1])
            change(&o)
            StatusListFixture.serve(try StatusListFixture.token(o))
            let result = await outcome(try StatusListFixture.credential(index: 1))
            #expect(isUnknown(result), "\(name): \(result)")
        }
    }

    @Test func aTokenSignedByATrustedChainOfAnotherHostIsUnknown() async throws {
        // The leaf names issuer.example.com only; the token and credential claim another host.
        let other = URL(string: "https://other.example.com")!
        let uri = "https://other.example.com/vci/status-lists/list-1"
        var o = options([1: 1])
        o.iss = other.absoluteString
        o.sub = uri
        StatusListFixture.serve(try StatusListFixture.token(o), uri: uri)
        let credential = try StatusListFixture.credential(index: 1, uri: uri, issuer: other)
        #expect(isUnknown(await outcome(credential)))
    }

    @Test func aListOnAnotherHostIsNeverFetched() async throws {
        let uri = "https://other.example.com/vci/status-lists/list-1"
        StatusListFixture.serve(try StatusListFixture.token(options()), uri: uri)
        for bad in [uri, "http://issuer.example.com/vci/status-lists/list-1", "https://issuer.example.com:8443/s/1", StatusListFixture.listURI + "?credential=1"] {
            let result = await outcome(try StatusListFixture.credential(index: 1, uri: bad))
            #expect(isUnknown(result), "\(bad)")
        }
        #expect(StubURLProtocol.seen.isEmpty)
    }

    @Test func aFailedFetchIsUnknown() async throws {
        let credential = try StatusListFixture.credential(index: 1)
        let uri = StatusListFixture.listURI
        for reply in [
            StubURLProtocol.Reply(status: 500), StubURLProtocol.Reply(status: 404),
            StubURLProtocol.Reply(status: 304), StubURLProtocol.Reply(status: 200, body: Data("not a token".utf8)),
            StubURLProtocol.Reply(status: 200, body: Data(count: CredentialStatusChecker.maxListBytes + 1)),
            StubURLProtocol.Reply(redirectTo: URL(string: "https://issuer.example.com/elsewhere")!),
            StubURLProtocol.Reply(failWith: .timedOut),
        ] {
            StubURLProtocol.reset()
            StubURLProtocol.on("GET", uri) { _ in reply }
            let result = await outcome(credential)
            #expect(isUnknown(result), "\(reply.status) \(String(describing: reply.failWith))")
        }
    }

    @Test func aTypeWithoutACertificatePolicyUsesTheKeyTheIssuerPublishes() async throws {
        let issuerKey = TestIssuer()
        let kid = issuerKey.kid
        var o = options([1: 1])
        o.signer = issuerKey.issuerKey
        o.x5c = nil
        o.kid = kid
        StatusListFixture.serve(try StatusListFixture.token(o))
        StubURLProtocol.on("GET", "https://issuer.example.com/.well-known/jwt-vc-issuer", json: issuerKey.jwks())
        let credential = try StatusListFixture.credential(index: 1)
        #expect(await outcome(credential, using: checker(trust: nil)) == .known(.revoked, listIssuedAt: listIssuedAt))
        // A key the issuer does not publish for that kid, or none published at all: unknown.
        o.signer = P256.Signing.PrivateKey()
        StatusListFixture.serve(try StatusListFixture.token(o))
        #expect(isUnknown(await outcome(credential, using: checker(trust: nil))))
        o.kid = "other"
        StatusListFixture.serve(try StatusListFixture.token(o))
        #expect(isUnknown(await outcome(credential, using: checker(trust: nil))))
        // A type that has a certificate policy never falls back to the published key.
        o.signer = issuerKey.issuerKey
        o.kid = kid
        StatusListFixture.serve(try StatusListFixture.token(o))
        #expect(isUnknown(await outcome(credential, using: checker())))
    }

    @Test func aTokenValidFromThePastIsAccepted() async throws {
        var o = options([1: 1])
        o.nbf = clock.value.addingTimeInterval(-3_600)
        StatusListFixture.serve(try StatusListFixture.token(o))
        #expect(await outcome(try StatusListFixture.credential(index: 1)) == .known(.revoked, listIssuedAt: listIssuedAt))
    }

    @Test func anExpiredCachedTokenIsFetchedAgainBeforeTheTtlRunsOut() async throws {
        var o = options([1: 1])
        o.exp = clock.value.addingTimeInterval(100)
        StatusListFixture.serve(try StatusListFixture.token(o))
        let checker = checker()
        let credential = try StatusListFixture.credential(index: 1)
        _ = await checker.check([credential])
        clock.value = clock.value.addingTimeInterval(101)
        // A new token is served: it is read at once, not answered as "expired" until the ttl ends.
        StatusListFixture.serve(try StatusListFixture.token(StatusListFixture.Options(now: clock.value, entries: [1: 2])))
        let result = await checker.check([credential])
        #expect(StubURLProtocol.requests(to: StatusListFixture.listURI).count == 2)
        guard case .known(.suspended, _) = result[credential.id] else { Issue.record("\(String(describing: result))"); return }
    }

    @Test func aShortLivedTokenDoesNotMakeTheWalletPoll() async throws {
        var o = options([1: 1])
        o.exp = clock.value.addingTimeInterval(5)
        StatusListFixture.serve(try StatusListFixture.token(o))
        let checker = checker()
        let credential = try StatusListFixture.credential(index: 1)
        _ = await checker.check([credential])
        // Expired, inside the floor: no second request, and the expired list is not believed.
        clock.value = clock.value.addingTimeInterval(10)
        let again = await checker.check([credential])
        #expect(again[credential.id].map(isUnknown) == true)
        #expect(StubURLProtocol.requests(to: StatusListFixture.listURI).count == 1)
    }

    @Test func anEntryTheListDoesNotHoldIsUnknown() async throws {
        StatusListFixture.serve(try StatusListFixture.token(options([5: 3])))
        #expect(isUnknown(await outcome(try StatusListFixture.credential(index: 5))))
        #expect(isUnknown(await outcome(try StatusListFixture.credential(index: 4096))))
    }

    // MARK: Caching

    @Test func oneFetchServesEveryCredentialOnTheListWithinItsTtl() async throws {
        StatusListFixture.serve(try StatusListFixture.token(options()))
        let checker = checker()
        let credentials = try [1, 2, 3].map { try StatusListFixture.credential(index: $0) }
        let first = await checker.check(credentials)
        #expect(first[credentials[0].id] == .known(.revoked, listIssuedAt: listIssuedAt))
        #expect(first[credentials[1].id] == .known(.suspended, listIssuedAt: listIssuedAt))
        #expect(StubURLProtocol.requests(to: StatusListFixture.listURI).count == 1)
        // Again, later but inside the ttl: still one request, the same answers.
        clock.value = clock.value.addingTimeInterval(299)
        #expect(await checker.check(credentials) == first)
        #expect(StubURLProtocol.requests(to: StatusListFixture.listURI).count == 1)
        // Past the ttl the list is read again.
        clock.value = clock.value.addingTimeInterval(2)
        _ = await checker.check(credentials)
        #expect(StubURLProtocol.requests(to: StatusListFixture.listURI).count == 2)
    }

    @Test func concurrentChecksShareOneRequest() async throws {
        StatusListFixture.serve(try StatusListFixture.token(options()))
        let checker = checker()
        let credential = try StatusListFixture.credential(index: 1)
        async let a = checker.check([credential])
        async let b = checker.check([credential])
        _ = await (a, b)
        #expect(StubURLProtocol.requests(to: StatusListFixture.listURI).count == 1)
    }

    @Test func aFailedFetchIsNotRepeatedBeforeTheBackoffEnds() async throws {
        let checker = checker()
        let credential = try StatusListFixture.credential(index: 1)
        StubURLProtocol.on("GET", StatusListFixture.listURI) { _ in .init(status: 503) }
        #expect(isUnknown(await outcome(credential, using: checker)))
        #expect(isUnknown(await outcome(credential, using: checker)))
        #expect(StubURLProtocol.requests(to: StatusListFixture.listURI).count == 1)
        clock.value = clock.value.addingTimeInterval(CredentialStatusChecker.failureBackoff + 1)
        StatusListFixture.serve(try StatusListFixture.token(StatusListFixture.Options(now: clock.value, entries: [1: 1])))
        #expect(await outcome(credential, using: checker) == .known(.revoked, listIssuedAt: Date(
            timeIntervalSince1970: (clock.value.timeIntervalSince1970 - 60).rounded(.down))))
        #expect(StubURLProtocol.requests(to: StatusListFixture.listURI).count == 2)
    }

    @Test func differentListsAreReadSeparately() async throws {
        let second = "https://issuer.example.com/vci/status-lists/list-2"
        StatusListFixture.serve(try StatusListFixture.token(options()))
        var o = options([1: 2])
        o.sub = second
        StatusListFixture.serve(try StatusListFixture.token(o), uri: second)
        let a = try StatusListFixture.credential(index: 1)
        let b = try StatusListFixture.credential(index: 1, uri: second)
        let result = await checker().check([a, b])
        #expect(result[a.id] == .known(.revoked, listIssuedAt: listIssuedAt))
        #expect(result[b.id] == .known(.suspended, listIssuedAt: listIssuedAt))
    }
}
}
