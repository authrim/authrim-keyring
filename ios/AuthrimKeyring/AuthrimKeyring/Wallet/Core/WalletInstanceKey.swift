import CryptoKit
import Foundation
import Security

/// Gives the key that stands for this installation towards one issuer.
///
/// An issuer that takes a Wallet Attestation reads the attested key (`cnf.jwk`) as the wallet
/// instance: Authrim keeps one identity credential per user and instance, and revokes the earlier
/// one when the same instance asks again. The key therefore has to stay the same between issuance
/// sessions. It is separate per issuer, so two issuers cannot match their records by it.
nonisolated protocol WalletInstanceKeyStore: Sendable {
    func key(for issuer: URL) throws -> WalletDPoPKey
}

/// Instance keys in the Secure Enclave. The Keychain holds only the enclave's wrapped handle, which
/// is useless on another device, and the item is neither synchronised nor part of a backup restore
/// to a different device (`WhenUnlockedThisDeviceOnly`). Using the key asks for no Face ID: it
/// authenticates the app installation, not the person.
///
/// SIMULATOR FALLBACK: as for `HolderKey`, only a DEBUG build on the simulator keeps a software key.
nonisolated struct KeychainWalletInstanceKeyStore: WalletInstanceKeyStore {
    static let service = "com.authrim.keyring.vc.instance-key"

    func key(for issuer: URL) throws -> WalletDPoPKey {
        let account = issuer.absoluteString
        if let stored = try load(account) {
            if let key = try? Self.restore(stored) { return key }
            // The enclave no longer accepts the handle (for example after the device was erased and
            // restored). It cannot come back, so start a new instance instead of failing for ever.
            let status = SecItemDelete(Self.query(account) as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else {
                throw WalletError.keyUnavailable("The wallet instance key could not be replaced (\(status)).")
            }
        }
        let created = try Self.generate()
        let status = SecItemAdd(
            Self.query(account).merging([
                kSecValueData as String: created,
                kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            ]) { $1 } as CFDictionary, nil)
        if status == errSecDuplicateItem, let stored = try load(account) {
            // Another session stored its key first; both must present the same one.
            return try Self.restore(stored)
        }
        guard status == errSecSuccess else {
            throw WalletError.keyUnavailable("The wallet instance key could not be stored (\(status)).")
        }
        return try Self.restore(created)
    }

    private static func query(_ account: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account,
         kSecAttrSynchronizable as String: false,
         kSecUseDataProtectionKeychain as String: true]
    }

    private func load(_ account: String) throws -> Data? {
        var request = Self.query(account)
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data else {
            // Not "missing": making a new key here would silently change the instance.
            throw WalletError.keyUnavailable("The wallet instance key could not be read (\(status)).")
        }
        return data
    }

    #if targetEnvironment(simulator) && DEBUG
    private static func generate() throws -> Data { P256.Signing.PrivateKey().rawRepresentation }

    private static func restore(_ stored: Data) throws -> WalletDPoPKey {
        guard let key = try? P256.Signing.PrivateKey(rawRepresentation: stored) else {
            throw WalletError.keyUnavailable("The wallet instance key is unreadable.")
        }
        return try WalletDPoPKey(x963PublicKey: key.publicKey.x963Representation) { message in
            try key.signature(for: message).rawRepresentation
        }
    }
    #else
    private static func generate() throws -> Data {
        guard SecureEnclave.isAvailable else {
            throw WalletError.keyUnavailable("This device has no Secure Enclave.")
        }
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .privateKeyUsage, &error)
        else { throw WalletError.keyUnavailable("The wallet instance key could not be created.") }
        do {
            return try SecureEnclave.P256.Signing.PrivateKey(accessControl: access).dataRepresentation
        } catch {
            throw WalletError.keyUnavailable("The wallet instance key could not be created.")
        }
    }

    private static func restore(_ stored: Data) throws -> WalletDPoPKey {
        guard let key = try? SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: stored) else {
            throw WalletError.keyUnavailable("The wallet instance key is unreadable.")
        }
        return try WalletDPoPKey(x963PublicKey: key.publicKey.x963Representation) { message in
            try key.signature(for: message).rawRepresentation
        }
    }
    #endif
}
