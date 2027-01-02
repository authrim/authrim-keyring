# Self-hosting HAIP in Keyring

Keyring can receive and present Verifiable Credentials (SD-JWT VC and ISO/IEC 18013-5 mdoc) using the OpenID4VCI 1.0, OpenID4VP 1.0, and HAIP 1.0 profiles — both for Authrim administrator sign-in and for general end-user identity credentials (company badges, university student IDs, etc.).

The Authrim project runs a wallet provider only for its own official build. If your company, school, or organization distributes its own iOS build from this open-source repository, you run your own wallet provider and set the Xcode build settings below; **no source-code changes are required**.

---

## 1. What you create

1. **An Apple Developer App** (your Team ID and Bundle ID, e.g. `com.example.wallet`) with:
   - **App Attest** capability enabled on the main app target
   - **Associated Domains** capability (`applinks:<your-callback-domain>`) for the `https` OAuth callback
   - **App Groups** (`group.<your-bundle-id>`) shared across the main app, `KeyringAutoFill`, and `KeyringDocumentProvider`
   - *(Optional, iOS 27.3+)* **Digital Credentials API** capabilities (`Mobile Document Provider` / `Verifiable Credential Provider`) on the main app and `KeyringDocumentProvider` extension if you want Safari DC API (`navigator.credentials.get`) presentation
2. **A Hardware-Backed Provider CA & Wallet Provider Service**:
   - Follow the complete step-by-step runbook in the `authrim` repository: [`docs/operations/wallet-provider-setup.md`](https://github.com/sgrastar/authrim/blob/main/docs/operations/wallet-provider-setup.md)
   - Uses a **P-384 hardware Root CA** (SmartCard-HSM, Nitrokey HSM, or YubiKey 5 PIV) → **P-384 Intermediate CAs** → short-lived **P-256 (`ES256`)** leaf signers.
3. **An App Link (AASA)**:
   - Host `https://<your-callback-domain>/.well-known/apple-app-site-association` for `/oauth/callback`.
4. **A Wallet Allowlist Entry** in your Authrim OP:
   - Register your `clientId`, `redirectUris`, and your Provider Root CA (`attestationRoots` and `keyAttestationRoots`).

---

## 2. Xcode Build Settings (`Release` / Self-Hosted `.xcconfig`)

Set these user-defined build settings (for example in your own `.xcconfig` or under `[config=Release]` in `project.xcproj`); each fills a key in `Config/AuthrimKeyring-Info.plist` and `Config/KeyringDocumentProvider-Info.plist`. Leave them empty and the build runs as a standard TOTP/Passkey authenticator without HAIP.

| Setting | Meaning |
|---|---|
| `DEVELOPMENT_TEAM` | Your Apple Developer Team ID |
| `PRODUCT_BUNDLE_IDENTIFIER` | Your app's Bundle ID (e.g. `com.example.wallet`) |
| `KEYRING_APP_GROUP` | Your shared App Group (e.g. `group.com.example.wallet`) |
| `WALLET_PROVIDER_ORIGIN` | `https` origin of your wallet provider (e.g. `https://wallet-provider.example.com`) |
| `WALLET_PROVIDER_ISSUER` | The provider's `iss` (defaults to `WALLET_PROVIDER_ORIGIN`) |
| `WALLET_PROVIDER_ROOT_1`, `_2` | Base64 DER of the provider Root CA(s) the wallet trusts (pin two during rotation) |
| `WALLET_CREDENTIAL_ISSUER_1`, `_2` | Exact `https://...` credential issuer URLs (your Authrim tenants) the provider attests for |
| `WALLET_CLIENT_ID` | Attestation `sub` / OP allowlist `clientId` (e.g. `example-wallet-ios`) |
| `WALLET_REDIRECT_URI` | Your `https` App Link callback (e.g. `https://wallet.example.com/oauth/callback`) |
| `AUTHRIM_ROOT_1`, `_2`, `_3` | Base64 DER of your organization's Authrim Root CA(s) / ISO 18013-5 IACA Root(s) |
| `AUTHRIM_CONSOLE_HOST_1` | Only needed if your Authrim Admin Console is on a different host than the issuer |
| `WALLET_PROVIDER_KIND` | `appAttest` (default for Release). `debugUnattested` is only available in Debug builds |

> A Release build refuses to start HAIP issuance when the provider origin, pinned provider roots, or issuer list is empty. There is no fallback to unattested requests, and `debugUnattested` is compiled out of Release builds.

---

## 3. Distribution Checklist (TestFlight / Enterprise / App Store)

1. **Entitlements & Bundle IDs**: Ensure `Config/AuthrimKeyring.entitlements`, `Config/KeyringAutoFill.entitlements`, and `Config/KeyringDocumentProvider.entitlements` reference your App Group and Keychain Access Group.
2. **TestFlight verification first**: TestFlight builds use Apple's **production** App Attest environment (unlike local Xcode Debug builds, which use the development App Attest environment). Verify one full credential issuance and presentation on a physical device via TestFlight before submitting to App Store Review.
3. **App Store Review Notes** (if submitting publicly to the App Store):
   - Briefly explain the OpenID4VCI 1.0 / OpenID4VP 1.0 / ISO 18013-5 mdoc credential wallet features and that no real government ID or special hardware is required for review.
   - Provide a working test issuer URL or QR-code flow (e.g. your public demo environment) so Apple reviewers can issue, view, and present a sample credential end-to-end.
   - Explain usage of Camera (TOTP & VC QR scanning), Face ID (app lock & Secure Enclave key authorization), and `KeyringDocumentProvider` (Safari Digital Credentials API presentation).

---

## 4. Testing without Apple setup

Use a Debug build with `WALLET_PROVIDER_KIND=debugUnattested` against a local/staging test provider that skips App Attest verification. The iOS Simulator does not support App Attest. Always switch to `appAttest` on a physical device before any release.

---

## 5. Trust Model

The wallet trusts only roots pinned in the build:
- **Provider roots (`WALLET_PROVIDER_ROOT_*`)**: validate wallet/key attestations before sending them to an issuer.
- **Issuer roots (`AUTHRIM_ROOT_*`)**: validate your organization's issuer `x5c`/`x5chain` certificates and signed presentation requests.

Keyring never installs a root certificate from an offer, credential, or network response. Rotating a root requires an app update; pin both the old and new root in `_1` and `_2` for a zero-downtime transition.
