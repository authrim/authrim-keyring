import SwiftUI

@main
struct AuthrimKeyringApp: App {
    @State private var store: AccountStore
    @State private var appLock: AppLock
    @State private var wallpaper: WallpaperStore
    @State private var wallet: WalletModel
    /// Settings > Developer; nil when this build has no wallet provider, so nothing could be added.
    @State private var developerIssuers: DeveloperIssuersModel?
    /// The made-up cards shown in place of the user's own while Demo Mode is on.
    @State private var demo: DemoMode.Session?
    @AppStorage(DemoMode.key) private var isDemoModeOn = false
    @Environment(\.scenePhase) private var scenePhase

    init() {
        // Before the stores read their settings from the App Group.
        SharedDefaults.migrateFromStandard()
        Wordmark.registerFont()
        #if DEBUG
        if ScreenshotDemo.isEnabled {
            _store = State(initialValue: ScreenshotDemo.makeStore())
            _appLock = State(initialValue: ScreenshotDemo.makeAppLock())
            _wallpaper = State(initialValue: ScreenshotDemo.makeWallpaper())
            _wallet = State(initialValue: Self.makeWallet().wallet)
            return
        }
        #endif
        _store = State(initialValue: AccountStore())
        _appLock = State(initialValue: AppLock())
        _wallpaper = State(initialValue: WallpaperStore())
        let services = Self.makeWallet()
        _wallet = State(initialValue: services.wallet)
        _developerIssuers = State(initialValue: services.developerIssuers)
        if UserDefaults.standard.bool(forKey: DemoMode.key) {
            _demo = State(initialValue: DemoMode.Session(fresh: false))
        }
    }

    /// The one place the wallet screens get their real services.
    private static func makeWallet() -> (wallet: WalletModel, developerIssuers: DeveloperIssuersModel?) {
        let store = KeychainCredentialStore()
        let eudiTestProvider = EUDITestKeyAttestationProvider()
        let eudiTestWalletProvider = EUDITestWalletAttestationProvider()
        let eudiTestIssuerTrust = EUDITestIssuerCertificateTrustSource(
            staticTestPolicy: EUDITestStaticTrustPolicy())
        // HAIP issuance and sign-in need a deployment configuration (provider, pinned roots, app link);
        // a build without one runs exactly as before, with no unattested fallback.
        #if DEBUG
        let isRelease = false
        #else
        let isRelease = true
        #endif
        let deployment = try? WalletDeploymentConfig.current()
        // Read before the first request, so an issuer added earlier works from launch.
        let developerStore = KeychainDeveloperIssuerStore()
        let registry = DeveloperIssuerRegistry(DeveloperIssuerRules.usable(
            (try? developerStore.loadAll()) ?? [], builtIn: deployment?.credentialIssuers ?? []))
        let haip = deployment.flatMap {
            try? WalletProviderFactory.make(config: $0, isRelease: isRelease, developerIssuers: registry)
        }
        let issuance: OpenID4VCIClient
        var login: HAIPLoginClient?
        // A status list is trusted the way the credential's own signature is.
        var statusTrust: any IssuerCertificateTrustSource = eudiTestIssuerTrust
        if let deployment, let haip {
            let developerTrust = DeveloperIssuerCertificateTrustSource(developerIssuers: registry)
            let compositeIssuerTrust = CompositeIssuerTrust(
                sources: [eudiTestIssuerTrust, haip.issuerTrust, developerTrust])
            issuance = OpenID4VCIClient(
                store: store,
                keyAttestationProvider: CompositeKeyAttestation(
                    providers: [eudiTestProvider, haip.keyAttestation], trust: [eudiTestProvider, haip.keyAttestationTrust]),
                keyAttestationTrustSource: CompositeKeyAttestation(
                    providers: [eudiTestProvider, haip.keyAttestation], trust: [eudiTestProvider, haip.keyAttestationTrust]),
                walletAttestationProvider: CompositeWalletAttestationProvider(providers: [eudiTestWalletProvider, haip.walletAttestation]),
                instanceKeys: KeychainWalletInstanceKeyStore(),
                issuerCertificateTrustSource: compositeIssuerTrust,
                redirectURI: deployment.redirectURI)
            statusTrust = compositeIssuerTrust
            login = HAIPLoginClient(
                roots: deployment.authrimRoots, consoleHosts: deployment.consoleHosts, developerIssuers: registry)
        } else {
            issuance = OpenID4VCIClient(
                store: store, keyAttestationProvider: eudiTestProvider,
                keyAttestationTrustSource: eudiTestProvider,
                walletAttestationProvider: eudiTestWalletProvider,
                instanceKeys: KeychainWalletInstanceKeyStore(),
                issuerCertificateTrustSource: eudiTestIssuerTrust)
        }
        var developer: DeveloperIssuersModel?
        if let deployment, haip != nil, let providerIssuer = deployment.providerIssuer {
            developer = DeveloperIssuersModel(
                info: .init(
                    clientID: deployment.clientID, redirectURI: deployment.redirectURI,
                    providerIssuer: providerIssuer, providerRoots: deployment.providerRoots),
                builtInIssuers: deployment.credentialIssuers, store: developerStore, registry: registry)
        }
        let haipPresentation = HAIPPresentationClient(
            roots: deployment?.authrimRoots ?? [],
            developerIssuers: registry)
        let wallet = WalletModel(
            issuance: issuance, store: store, login: login, haipPresentation: haipPresentation,
            developerIssuers: haip == nil ? nil : registry,
            builtInIssuers: haip == nil ? [] : (deployment?.credentialIssuers ?? []).sorted().compactMap { URL(string: $0) },
            statusChecker: CredentialStatusChecker(trust: statusTrust))
        return (wallet, developer)
    }

    /// Whether the cards are the screenshots' fictional ones, which must not
    /// replace the AutoFill suggestions of this device.
    private var isScreenshotDemo: Bool {
        #if DEBUG
        ScreenshotDemo.isEnabled
        #else
        false
        #endif
    }

    private struct AutoFillRegistration: Hashable {
        var identities: CredentialIdentitySync.Identities?
        var isActive: Bool
    }

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(demo?.store ?? store)
                .environment(appLock)
                .environment(wallpaper)
                .environment(demo?.wallet ?? wallet)
                .environment(developerIssuers)
                .task {
                    store.load()
                    wallet.load()
                    developerIssuers?.load()
                }
                .onChange(of: isDemoModeOn) { _, isOn in
                    #if DEBUG
                    guard !ScreenshotDemo.isEnabled else { return }
                    #endif
                    demo?.end()
                    demo = isOn ? DemoMode.Session(fresh: true) : nil
                    if !isOn {
                        // Picks up what AutoFill or iCloud changed while the made-up cards were shown.
                        store.load()
                        wallet.load()
                    }
                }
                // RootView reloads the stores it shows; in Demo Mode the user's own are
                // reloaded here, for AutoFill below.
                .onChange(of: scenePhase) { _, phase in
                    if phase == .active, demo != nil {
                        store.load()
                    }
                    // The Keychain may have been unreadable at launch (a locked device); the wallet
                    // services then start without the developer issuers until this reads them.
                    if phase == .active { developerIssuers?.load() }
                }
                // Keeps AutoFill suggestions in step with the cards, including changes
                // that arrive through iCloud. Also runs on each return to the app, in
                // case AutoFill was turned on in Settings meanwhile. Always the user's own
                // cards, also in Demo Mode.
                .task(id: AutoFillRegistration(identities: store.autoFillIdentities, isActive: scenePhase == .active)) {
                    guard scenePhase == .active, !isScreenshotDemo, let identities = store.autoFillIdentities else { return }
                    await CredentialIdentitySync.replace(with: identities)
                }
        }
    }
}
