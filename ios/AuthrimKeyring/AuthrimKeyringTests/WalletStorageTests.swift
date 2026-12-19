import CryptoKit
import Foundation
import Testing
@testable import AuthrimKeyring

/// Keychain-backed pieces. They run in the app-hosted test bundle on the simulator, where holder keys
/// use the DEBUG software fallback; the Secure Enclave path needs a real device.
@Suite(.serialized)
struct WalletStorageTests {
    private func credential(tag: String) -> StoredCredential {
        StoredCredential(
            id: UUID(), issuer: URL(string: "https://issuer.example.com")!, issuerDisplayName: nil,
            credentialConfigurationId: "admin", vct: "v", credentialName: "Admin", claims: ["email": "a@example.com"],
            issuedAt: Date(), expiresAt: Date().addingTimeInterval(60), keyTag: tag,
            confirmationCode: "ABCD-EFGH", sdJwt: "a.b.c~")
    }

    @Test func storeRoundTripDeletesItsKey() throws {
        let deletedTags = Box<[String]>([])
        let store = KeychainCredentialStore(service: "com.authrim.keyring.vc.test.\(UUID().uuidString)") { deletedTags.value.append($0) }
        let item = credential(tag: "tag-1")
        try store.save(item)
        try store.save(item)  // update in place
        #expect(try store.loadAll() == [item])
        try store.delete(item)
        #expect(try store.loadAll().isEmpty)
        #expect(deletedTags.value == ["tag-1"])
    }

    @Test func defaultServiceIsSeparateFromAccountStores() {
        #expect(KeychainCredentialStore.service == "com.authrim.keyring.vc")
        #expect(KeychainStore().service != KeychainCredentialStore.service)
    }

    @Test @MainActor func bulkRemoveDeletesSelectedAndPreservesSharedKeys() throws {
        let deletedTags = Box<[String]>([])
        let store = KeychainCredentialStore(service: "com.authrim.keyring.vc.test.\(UUID().uuidString)") { deletedTags.value.append($0) }
        var sharedA = credential(tag: "tag-shared")
        sharedA.secondFactorRegisteredAt = Date()
        let sharedB = credential(tag: "tag-shared")
        let unique = credential(tag: "tag-unique")
        try store.save(sharedA)
        try store.save(sharedB)
        try store.save(unique)

        let wallet = WalletModel(issuance: PreviewIssuance(preview: .success, issue: .success), store: store)
        wallet.load()
        #expect(wallet.credentials.count == 3)

        // Removing only sharedA + unique deletes tag-unique, keeps tag-shared (still used by sharedB).
        #expect(wallet.deletesAnyKey(removing: [sharedA.id, unique.id]) == true)
        #expect(wallet.deletesSecondFactorKey(removing: [sharedA.id]) == false)
        #expect(wallet.deletesSecondFactorKey(removing: [sharedA.id, sharedB.id]) == true)

        let failed = wallet.remove(ids: [sharedA.id, unique.id])
        #expect(failed.isEmpty)
        #expect(wallet.credentials.map(\.id) == [sharedB.id])
        #expect(deletedTags.value == ["tag-unique"])
        #expect(try store.loadAll().map(\.id) == [sharedB.id])

        // Removing the remaining sharedB now deletes tag-shared as well.
        let failedLast = wallet.remove(ids: [sharedB.id])
        #expect(failedLast.isEmpty)
        #expect(wallet.credentials.isEmpty)
        #expect(deletedTags.value == ["tag-unique", "tag-shared"])
    }

    @Test @MainActor func bulkRemoveReportsPartialFailures() {
        let c1 = credential(tag: "tag-1")
        let c2 = credential(tag: "tag-2")
        final class FailingStore: CredentialStore {
            var items: [StoredCredential]
            let failID: UUID
            init(items: [StoredCredential], failID: UUID) {
                self.items = items
                self.failID = failID
            }
            func loadAll() throws -> [StoredCredential] { items }
            func save(_ credential: StoredCredential) throws { items.append(credential) }
            func delete(_ credential: StoredCredential) throws {
                if credential.id == failID { throw WalletError.storage("boom") }
                items.removeAll { $0.id == credential.id }
            }
        }
        let store = FailingStore(items: [c1, c2], failID: c2.id)
        let wallet = WalletModel(issuance: PreviewIssuance(preview: .success, issue: .success), store: store)
        wallet.load()

        let failed = wallet.remove(ids: [c1.id, c2.id])
        #expect(failed == [c2.id])
        #expect(wallet.credentials.map(\.id) == [c2.id])
        #expect(wallet.lastError != nil)
    }

    @Test @MainActor func walletInitiatedShortcutsPersistDeduplicateAndRemove() throws {
        let suiteName = "com.authrim.keyring.shortcuts.test.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let store = MemoryStore()
        let issuer = try #require(URL(string: "https://www.certification.openid.net/test/a/authrim-keyring-vci-wallet/"))
        let wallet = WalletModel(
            issuance: PreviewIssuance(preview: .success, issue: .success),
            store: store,
            shortcutDefaults: defaults
        )
        #expect(wallet.walletInitiatedShortcuts.isEmpty)

        let added = try #require(wallet.addWalletInitiatedShortcut(issuer: issuer, configurationId: "eu.europa.ec.eudi.pid.1"))
        let duplicate = try #require(wallet.addWalletInitiatedShortcut(issuer: issuer, configurationId: "eu.europa.ec.eudi.pid.1"))
        #expect(added.id == duplicate.id)
        #expect(wallet.walletInitiatedShortcuts.count == 1)

        // Reloading from UserDefaults restores the shortcut.
        let reloaded = WalletModel(
            issuance: PreviewIssuance(preview: .success, issue: .success),
            store: store,
            shortcutDefaults: defaults
        )
        #expect(reloaded.walletInitiatedShortcuts == [added])

        // Starting the shortcut stages a camera offer so AddAccountView can dismiss cleanly.
        reloaded.startWalletInitiatedShortcut(added)
        #expect(reloaded.cameraOfferWaitsForAddSheet == true)
        #expect(reloaded.incomingOffer != nil)

        // Removing persists the deletion.
        reloaded.removeWalletInitiatedShortcut(added)
        #expect(reloaded.walletInitiatedShortcuts.isEmpty)
        let afterDelete = WalletModel(
            issuance: PreviewIssuance(preview: .success, issue: .success),
            store: store,
            shortcutDefaults: defaults
        )
        #expect(afterDelete.walletInitiatedShortcuts.isEmpty)
    }

    #if targetEnvironment(simulator) && DEBUG
    @Test func simulatorHolderKeySignsAndDeletes() throws {
        let tag = HolderKey.makeTag()
        let key = try HolderKey.create(tag: tag)
        defer { try? HolderKey.delete(tag: tag) }
        let message = Data("message".utf8)
        let signature = try P256.Signing.ECDSASignature(rawRepresentation: key.sign(message))
        #expect(try #require(key.publicJWK.cryptoKey).isValidSignature(signature, for: message))
        #expect(key.publicJWK.x.count == 43 && key.publicJWK.y.count == 43)
        try HolderKey.delete(tag: tag)
        try HolderKey.delete(tag: tag)  // idempotent
    }
    #endif
}
