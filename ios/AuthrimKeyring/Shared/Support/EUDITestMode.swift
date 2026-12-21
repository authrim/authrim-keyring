import Foundation

/// User opt-in for Keyring's narrowly scoped reference-issuer interoperability policy.
/// These preferences never replace signature, certificate, expiry or issuer checks.
nonisolated enum EUDITestMode {
    static let enabledKey = "eudiTestModeEnabled"
    static let pidKey = "eudiTestPIDEnabled"
    static let pubEAAKey = "eudiTestPubEAAEnabled"
    static let otherKey = "eudiTestOtherCredentialsEnabled"

    /// The Staging build is for testing, so it accepts the EUDI reference issuer until the person
    /// turns that off. Every other build keeps it off until it is turned on in Settings.
    static let isOnByDefault = Bundle.main.bundleIdentifier?.hasSuffix(".staging") == true

    enum Category: Hashable, Sendable {
        case pid
        case pubEAA
        case other

        var key: String {
            switch self {
            case .pid: EUDITestMode.pidKey
            case .pubEAA: EUDITestMode.pubEAAKey
            case .other: EUDITestMode.otherKey
            }
        }
    }

    static func isEnabled(_ category: Category) -> Bool {
        isEnabled(category, defaults: .standard)
    }

    static func isEnabled(_ category: Category, defaults: UserDefaults) -> Bool {
        guard defaults.object(forKey: enabledKey) as? Bool ?? isOnByDefault else { return false }
        return defaults.object(forKey: category.key) as? Bool ?? true
    }
}
