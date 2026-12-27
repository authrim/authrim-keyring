import CryptoKit
import Foundation
import SwiftUI
import Testing
@testable import AuthrimKeyring

/// The wallet-initiated identity credential: its offer, what replaces what, how it reads on screen,
/// and that it is never treated as an administrator credential. No network.
@MainActor
struct IdentityCredentialTests {
    static let issuer = URL(string: "https://issuer.example.com")!

    static func stored(
        vct: String = AuthrimCATrustSource.identityVCT, issuer: URL = IdentityCredentialTests.issuer,
        issuedAt: Date = Date(timeIntervalSince1970: 1_000), keyTag: String = UUID().uuidString,
        claims: [String: String] = [:], confirmedAt: Date? = nil
    ) -> StoredCredential {
        StoredCredential(
            id: UUID(), issuer: issuer, issuerDisplayName: nil, credentialConfigurationId: "x", vct: vct,
            credentialName: "Authrim Identity Credential", claims: claims, issuedAt: issuedAt, expiresAt: nil,
            keyTag: keyTag, confirmationCode: "ABCD-EFGH", sdJwt: "a.b.c~", confirmedAt: confirmedAt)
    }

    // MARK: Offer

    @Test func buildsAnInlineHAIPOfferWithoutIssuerState() throws {
        let text = try #require(IdentityCredential.offer(issuer: Self.issuer))
        #expect(text.hasPrefix("haip-vci://?credential_offer=%7B"))
        #expect(CredentialOfferLink.isOffer(text))
        guard case .inline(let data) = try CredentialOfferParser.source(of: text) else {
            Issue.record("not an inline offer"); return
        }
        let parsed = try CredentialOfferParser.parse(json: data)
        #expect(parsed == ParsedOffer(
            credentialIssuer: "https://issuer.example.com", configurationIds: ["AuthrimIdentityCredential"],
            grant: .authorizationCode(issuerState: nil, authorizationServer: nil)))
        #expect(IdentityCredential.isWalletInitiated(offer: text))
        #expect(!text.contains("tx_code") && !text.contains("pre-authorized"))
    }

    @Test func aPathInTheIssuerSurvivesEncoding() throws {
        let issuer = try #require(URL(string: "https://issuer.example.com/tenants/a+b"))
        let text = try #require(IdentityCredential.offer(issuer: issuer))
        guard case .inline(let data) = try CredentialOfferParser.source(of: text) else { return }
        #expect(try CredentialOfferParser.parse(json: data).credentialIssuer == issuer.absoluteString)
    }

    @Test func onlyTheIdentityOfferWithoutStateCountsAsWalletInitiated() throws {
        func offer(_ object: [String: Any]) throws -> String {
            let json = try JSONSerialization.data(withJSONObject: object)
            return "haip-vci://?credential_offer=" + String(decoding: json, as: UTF8.self)
                .addingPercentEncoding(withAllowedCharacters: .alphanumerics)!
        }
        let base: [String: Any] = ["credential_issuer": TestIssuer.base]
        #expect(try !IdentityCredential.isWalletInitiated(offer: offer(base.merging([
            "credential_configuration_ids": ["admin"], "grants": ["authorization_code": [String: Any]()]]) { $1 })))
        #expect(try !IdentityCredential.isWalletInitiated(offer: offer(base.merging([
            "credential_configuration_ids": ["AuthrimIdentityCredential"],
            "grants": ["authorization_code": ["issuer_state": "s"]]]) { $1 })))
        #expect(!IdentityCredential.isWalletInitiated(offer: "haip-vci://test"))
    }

    @Test func theWalletOffersTheIssuersOfTheBuildAndOfDeveloperSettingsOnlyWithHAIP() throws {
        let built = [try #require(URL(string: "https://a.example.com")), try #require(URL(string: "https://b.example.com"))]
        let developer = DeveloperIssuerRegistry([
            DeveloperIssuer(id: UUID(), issuer: "https://dev.example.com", rootDER: Data([1]), addedAt: .now),
            DeveloperIssuer(id: UUID(), issuer: "https://a.example.com", rootDER: Data([1]), addedAt: .now),
        ])
        let none = WalletModel(issuance: PreviewIssuance(), store: MemoryStore(), builtInIssuers: built)
        #expect(none.identityCredentialIssuers.isEmpty)
        let wallet = WalletModel(
            issuance: PreviewIssuance(), store: MemoryStore(), developerIssuers: developer, builtInIssuers: built)
        #expect(wallet.identityCredentialIssuers.map(\.absoluteString)
            == ["https://a.example.com", "https://b.example.com", "https://dev.example.com"])

        wallet.startIdentityCredential(issuer: try #require(URL(string: "https://evil.example.com")))
        #expect(wallet.incomingOffer == nil)
        wallet.startIdentityCredential(issuer: built[1])
        let text = try #require(wallet.incomingOffer?.text)
        #expect(IdentityCredential.isWalletInitiated(offer: text) && text.contains("b.example.com"))
        #expect(wallet.incomingOfferFlow?.isWalletInitiated == true)
    }

    // MARK: Replacement

    @Test func replacesOnlyOlderIdentityCredentialsOfTheSameIssuer() {
        let mine = ["email": "a@example.com"]
        let new = Self.stored(issuedAt: Date(timeIntervalSince1970: 2_000), claims: mine)
        let old = Self.stored(claims: mine)
        let otherIssuer = Self.stored(issuer: URL(string: "https://other.example.com")!, claims: mine)
        let otherType = Self.stored(vct: AuthrimCATrustSource.adminVCT, claims: mine)
        let newer = Self.stored(issuedAt: Date(timeIntervalSince1970: 3_000), claims: mine)
        let found = IdentityCredential.superseded(by: new, in: [new, old, otherIssuer, otherType, newer])
        #expect(found.map(\.id) == [old.id])
        #expect(IdentityCredential.superseded(by: otherType, in: [old, new]).isEmpty)
    }

    @Test func onlyTheSamePersonIsReplaced() {
        let new = Self.stored(issuedAt: Date(timeIntervalSince1970: 2_000), claims: [
            "email": "a@example.com", "given_name": "Taro", "family_name": "Yamada"])
        func old(_ claims: [String: String]) -> StoredCredential { Self.stored(claims: claims) }
        let sameEmailOnly = old(["email": "a@example.com"])
        let sameNameNoEmail = old(["given_name": "Taro", "family_name": "Yamada", "birthdate": "1990-05-17"])
        let otherEmail = old(["email": "b@example.com", "given_name": "Taro"])
        let sameEmailOtherName = old(["email": "a@example.com", "given_name": "Hanako"])
        let nothingShared = old(["birthdate": "1990-05-17"])
        let noClaims = old([:])
        let all = [sameEmailOnly, sameNameNoEmail, otherEmail, sameEmailOtherName, nothingShared, noClaims]
        #expect(Set(IdentityCredential.superseded(by: new, in: all).map(\.id)) == [sameEmailOnly.id, sameNameNoEmail.id])
    }

    @Test func credentialsIssuedTogetherNeverReplaceEachOther() {
        let at = Date(timeIntervalSince1970: 2_000)
        let first = Self.stored(issuedAt: at, claims: ["email": "a@example.com"])
        let second = Self.stored(issuedAt: at, claims: ["email": "a@example.com"])
        #expect(IdentityCredential.superseded(by: second, in: [first, second]).map(\.id) == [first.id])
        #expect(IdentityCredential.superseded(by: second, in: [first, second], excluding: [first.id, second.id]).isEmpty)
        let store = FlakyDeleteStore()
        store.items = [first, second]
        #expect(IdentityCredential.removeSuperseded(by: second, from: store, excluding: [first.id, second.id]) == 0)
        #expect(store.items.count == 2)
    }

    @Test func aFailedRemovalIsNotAnError() throws {
        let store = FlakyDeleteStore()
        let mine = ["email": "a@example.com"]
        let old = Self.stored(claims: mine), other = Self.stored(vct: AuthrimCATrustSource.adminVCT, claims: mine)
        let new = Self.stored(issuedAt: Date(timeIntervalSince1970: 2_000), claims: mine)
        store.items = [old, other, new]
        store.failing = [old.id]
        #expect(IdentityCredential.removeSuperseded(by: new, from: store) == 0)
        #expect(store.items.count == 3)
        store.failing = []
        #expect(IdentityCredential.removeSuperseded(by: new, from: store) == 1)
        #expect(Set(store.items.map(\.id)) == [other.id, new.id])
    }

    // MARK: Display

    @Test func birthdateIsADateWithoutTimeZoneShift() {
        let en = Locale(identifier: "en_US"), ja = Locale(identifier: "ja_JP")
        #expect(IdentityCredential.birthdateText("1990-12-31", locale: en) == "December 31, 1990")
        #expect(IdentityCredential.birthdateText("1990-12-31", locale: ja) == "1990年12月31日")
        #expect(IdentityCredential.birthdateText("2000-01-01", locale: en) == "January 1, 2000")
        for bad in ["1990-02-30", "1990-13-01", "1990", "1990-12", "12/31/1990", "1990-12-31T00:00:00Z", ""] {
            #expect(IdentityCredential.birthdateText(bad, locale: en) == nil, Comment(rawValue: bad))
        }
    }

    @Test func theCardShowsTheNameAndEmailAndTheBirthdateAsADate() {
        let credential = Self.stored(claims: [
            "given_name": "Taro", "family_name": "Yamada", "email": "t@example.com", "birthdate": "1990-05-17"])
        #expect(credential.summary == "\(credential.identityHolderName ?? "?") · t@example.com")
        #expect(credential.identityHolderName?.contains("Taro") == true && credential.identityHolderName?.contains("Yamada") == true)
        let id = "n" + Base64URL.encode(Data("birthdate".utf8))
        let shown = credential.displayValue(claimID: id, value: "1990-05-17", locale: Locale(identifier: "en_US"))
        #expect(shown == "May 17, 1990")
        // Another claim, and other credential types, are left as they are.
        #expect(credential.displayValue(claimID: "n" + Base64URL.encode(Data("email".utf8)), value: "1990-05-17") == "1990-05-17")
        let admin = Self.stored(vct: AuthrimCATrustSource.adminVCT)
        #expect(admin.displayValue(claimID: id, value: "1990-05-17") == "1990-05-17")
    }

    @Test func anyClaimMayBeAbsent() {
        #expect(Self.stored(claims: [:]).summary == nil)
        #expect(Self.stored(claims: ["email": "t@example.com"]).summary == "t@example.com")
        #expect(Self.stored(claims: ["given_name": "Taro"]).identityHolderName == "Taro")
        #expect(Self.stored(claims: ["family_name": "Yamada"]).identityHolderName == "Yamada")
    }

    // MARK: Trust

    @Test func theIdentityTypeIsTrustedForItsSignatureButIsNotTheAdminType() {
        let source = AuthrimCATrustSource(roots: [Data([1])])
        #expect(source.supports(issuer: Self.issuer, vct: AuthrimCATrustSource.identityVCT))
        #expect(source.supports(issuer: Self.issuer, vct: AuthrimCATrustSource.adminVCT))
        #expect(source.supportsMdoc(issuer: Self.issuer, docType: AuthrimCATrustSource.mdlDocType))
        #expect(!source.supports(issuer: Self.issuer, vct: "urn:authrim:credentials:age-verification:v1"))
        #expect(AuthrimCATrustSource.identityVCT != AuthrimCATrustSource.adminVCT)
        #expect(!AuthrimCATrustSource(roots: []).supports(issuer: Self.issuer, vct: AuthrimCATrustSource.identityVCT))
        #expect(!AuthrimCATrustSource(roots: []).supportsMdoc(issuer: Self.issuer, docType: AuthrimCATrustSource.mdlDocType))
    }

    @Test func anIdentityCredentialNeverConfirmsAnIssuer() {
        let confirmed = Self.stored(confirmedAt: .now)
        #expect(IssuerTrust.of(Self.issuer, trusted: [], credentials: [confirmed]) == .unconfirmed)
        let admin = Self.stored(vct: AuthrimCATrustSource.adminVCT, confirmedAt: .now)
        #expect(IssuerTrust.of(Self.issuer, trusted: [], credentials: [confirmed, admin]) != .unconfirmed)
    }

    @Test func noHintMakesAnIdentityCredentialReuseAKey() throws {
        let signer = TestSigner(tag: "t", key: .init())
        var options = TestIssuer.Options()
        options.vct = AuthrimCATrustSource.identityVCT
        let sd = try TestIssuer().sdJwt(holder: signer.publicJWK, options)
        let held = StoredCredential(
            id: UUID(), issuer: Self.issuer, issuerDisplayName: nil, credentialConfigurationId: "AuthrimIdentityCredential",
            vct: AuthrimCATrustSource.identityVCT, credentialName: "I", claims: [:], issuedAt: .now, expiresAt: nil,
            keyTag: "t", confirmationCode: "A", sdJwt: sd)
        let hint = Base64URL.encode(signer.publicJWK.thumbprint)
        #expect(HolderKeyRenewal.thumbprint(of: held) == hint)
        #expect(HolderKeyRenewal.renewable(
            from: [held], issuer: Self.issuer, vct: AuthrimCATrustSource.identityVCT, hints: [hint]) == nil)
        // Nor does it stand in for an administrator credential when an admin one is renewed.
        #expect(HolderKeyRenewal.renewable(
            from: [held], issuer: Self.issuer, vct: AuthrimCATrustSource.adminVCT, hints: [hint]) == nil)
    }

    // MARK: Messages

    private func text(_ key: LocalizedStringKey) -> String {
        Mirror(reflecting: key).children.first { $0.label == "key" }?.value as? String ?? ""
    }

    @Test func eachIssuerRefusalHasItsOwnWordsAndRetryRule() {
        let cases: [(WalletError, Bool)] = [
            (.credentialNotOffered, false), (.issuerUnavailable, true), (.authorizationDenied, true),
            (.credentialRefused(.claimsChanged), true), (.credentialRefused(.notEligible), false),
            (.credentialRefused(.keyStorageInsufficient), false), (.credentialRefused(.invalidProof), true),
        ]
        var titles = Set<String>()
        for (error, canRetry) in cases {
            #expect(error.canRetry == canRetry, Comment(rawValue: "\(error)"))
            #expect(!text(error.title).isEmpty && !text(error.message).isEmpty)
            titles.insert(text(error.title(walletInitiated: true)))
            for reason in ["one-time code", "new offer", "scan it again"] {
                #expect(!text(error.message(walletInitiated: true)).contains(reason), Comment(rawValue: "\(error)"))
            }
        }
        #expect(titles.count == cases.count)
        #expect(text(WalletError.credentialNotOffered.title) != text(WalletError.notAnOffer.title))
    }

    @Test func aWalletInitiatedFailureNeverMentionsAnOfferOrAOneTimeCode() {
        let errors: [WalletError] = [
            .offerConsumed("x"), .offerRejected, .invalidCredential("x"), .storage("x"), .invalidIssuer("x"),
            .unsupportedKeyAttestation, .unsupportedCredentialEncryption, .unsupportedIssuerCertificateTrust,
            .authorizationDenied,
        ]
        for error in errors {
            let message = text(error.message(walletInitiated: true))
            #expect(!message.contains("one-time") && !message.contains("new offer") && !message.contains("scan it again"),
                    Comment(rawValue: "\(error)"))
            #expect(!text(error.title(walletInitiated: true)).contains("Offer"), Comment(rawValue: "\(error)"))
        }
        #expect(WalletError.offerConsumed("x").canRetry(walletInitiated: true))
        #expect(!WalletError.offerConsumed("x").canRetry(walletInitiated: false))
    }
}

/// A store whose delete fails for chosen credentials.
final class FlakyDeleteStore: CredentialStore, @unchecked Sendable {
    var items: [StoredCredential] = []
    var failing: Set<UUID> = []
    func loadAll() throws -> [StoredCredential] { items }
    func save(_ credential: StoredCredential) throws { items.append(credential) }
    func delete(_ credential: StoredCredential) throws {
        if failing.contains(credential.id) { throw WalletError.storage("busy") }
        items.removeAll { $0.id == credential.id }
    }

    @Test func theEUDITestEntryIsAnOrdinaryOfferShownOnlyWhileItsTestModeIsOn() throws {
        #expect(TestIssuerEntry.available(isEnabled: { _ in false }).isEmpty)
        #expect(TestIssuerEntry.available(isEnabled: { $0 == .pid }).map(\.id) == ["eudi-pid", "eudi-mdoc-pid"])
        #expect(TestIssuerEntry.available(isEnabled: { $0 == .pubEAA }).map(\.id) == ["eudi-ehic", "eudi-hiid", "eudi-mdoc-ehic", "eudi-mdoc-hiid"])
        #expect(TestIssuerEntry.available(isEnabled: { _ in true }).count == 26)
        #expect(Set(TestIssuerEntry.eudi.map(\.id)).count == 26)
        #expect(Set(TestIssuerEntry.eudi.map(\.configurationId)).count == 26)
        #expect(Set(TestIssuerEntry.eudi.map(\.name)) == ["EUDI reference issuer (SD-JWT)", "EUDI reference issuer (mdoc)"])
        for entry in TestIssuerEntry.eudi { #expect(entry.offer != nil) }
        let policy = EUDITestStaticTrustPolicy(isEnabled: { _ in true })
        let eudiURL = try #require(URL(string: "https://issuer.eudiw.dev"))
        let now = Date(timeIntervalSince1970: 1_794_182_400)
        #expect(policy.supportsMdoc(issuer: eudiURL, docType: "eu.europa.ec.eudi.pid.1"))
        #expect(try policy.trustedRoots(issuer: eudiURL, vct: "eu.europa.ec.eudi.pid.1", now: now).count == 2)
        let trustSource = EUDITestIssuerCertificateTrustSource(staticTestPolicy: policy, now: { now })
        #expect(trustSource.supportsMdoc(issuer: eudiURL, docType: "eu.europa.ec.eudi.pid.1"))
        for doctype in ["eu.europa.ec.eudi.ehic.1", "eu.europa.ec.eudi.hiid.1", "org.iso.18013.5.1.mDL", "org.iso.23220.2.photoid.1"] {
            #expect(policy.supportsMdoc(issuer: eudiURL, docType: doctype))
            #expect(trustSource.supportsMdoc(issuer: eudiURL, docType: doctype))
            #expect(try policy.trustedRoots(issuer: eudiURL, vct: doctype, now: now).count == 1)
        }
        let offer = try #require(TestIssuerEntry.eudiPID.offer)
        guard case .inline(let data)? = try? CredentialOfferParser.source(of: offer) else {
            Issue.record("not an inline offer")
            return
        }
        let parsed = try CredentialOfferParser.parse(json: data)
        #expect(parsed.credentialIssuer == "https://issuer.eudiw.dev")
        #expect(parsed.configurationIds == ["eu.europa.ec.eudi.pid_vc_sd_jwt"])
        #expect(parsed.grant == .authorizationCode(issuerState: nil, authorizationServer: nil))
        // Not the identity credential's entry: none of its special handling applies.
        #expect(!IdentityCredential.isWalletInitiated(offer: offer))
    }

    @Test func onlyTheAdministratorCredentialLeadsWithItsConfirmationCode() {
        #expect(IdentityCredentialTests.stored(vct: AuthrimCATrustSource.adminVCT).issuerShowsConfirmationCode)
        #expect(!IdentityCredentialTests.stored(vct: AuthrimCATrustSource.identityVCT).issuerShowsConfirmationCode)
        #expect(!IdentityCredentialTests.stored(vct: "urn:eudi:pid:1").issuerShowsConfirmationCode)
    }
}
