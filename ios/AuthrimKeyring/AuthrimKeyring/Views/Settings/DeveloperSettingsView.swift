import SwiftUI

/// Settings > Developer: the credential issuers this build accepts, the ones the user added, and
/// what to register on an Authrim deployment so it issues to this wallet.
struct DeveloperSettingsView: View {
    @Environment(DeveloperIssuersModel.self) private var model
    @Environment(WalletModel.self) private var wallet
    @Environment(AppLock.self) private var appLock
    @State private var isAdding = false
    @State private var removing: DeveloperIssuer?
    @State private var failure: String?
    @State private var walletInitiatedIssuer = ""
    @State private var walletInitiatedConfigID = "eu.europa.ec.eudi.pid.1"
    @State private var shortcutAddedFeedback = false

    var body: some View {
        Form {
            Section {
                ForEach(model.entries) { entry in
                    VStack(alignment: .leading, spacing: 4) {
                        Text(entry.issuer)
                            .textSelection(.enabled)
                        Text("Root \(DeveloperCertificate.grouped(entry.fingerprint))")
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                        if model.unused.contains(entry.id) {
                            Label("Not in use: the certificate is no longer valid, or this build now lists the host itself.", systemImage: "exclamationmark.triangle.fill")
                                .font(.caption)
                                .foregroundStyle(.orange)
                        }
                    }
                    .swipeActions {
                        Button("Remove", role: .destructive) { removing = entry }
                    }
                }
                Button("Add Issuer", systemImage: "plus") { isAdding = true }
                    .disabled(model.entries.count >= DeveloperIssuerRules.limit || model.loadError != nil)
            } header: {
                Text("Issuers You Added")
            } footer: {
                if let loadError = model.loadError {
                    Text("The list could not be read: \(loadError)")
                } else {
                    Text("For trying Keyring with your own Authrim deployment. Keyring then accepts administrator credentials and sign-in requests from that address, signed under the root you add. Add only a deployment you run or trust: anyone who controls it can ask this device to sign in to it.")
                }
            }

            EUDITestSettingsSection()

            Section {
                if !model.entries.isEmpty {
                    Menu("Fill From Added Issuers", systemImage: "list.bullet") {
                        ForEach(model.entries) { entry in
                            Button(entry.issuer) {
                                walletInitiatedIssuer = entry.issuer
                            }
                        }
                    }
                }
                TextField("https://www.certification.openid.net/test/a/...", text: $walletInitiatedIssuer)
                    .keyboardType(.URL)
                    .textContentType(.URL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                TextField("eu.europa.ec.eudi.pid.1", text: $walletInitiatedConfigID)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                Button("Request Credential", systemImage: "arrow.down.doc") {
                    startWalletInitiated()
                }
                .disabled(
                    walletInitiatedIssuer.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        || walletInitiatedConfigID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                )
                Button("Add to Identity Credential List", systemImage: "plus.circle") {
                    addWalletInitiatedShortcut()
                }
                .disabled(
                    walletInitiatedIssuer.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        || walletInitiatedConfigID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                )
                if shortcutAddedFeedback {
                    Label("Added to Identity Credential", systemImage: "checkmark.circle.fill")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            } header: {
                Text("Wallet-Initiated Issuance")
            } footer: {
                Text("Starts an OpenID4VCI authorization code flow directly from Keyring using the issuer URL and credential configuration ID, or saves it as a shortcut in Get an Identity Credential.")
            }
            .onChange(of: walletInitiatedIssuer) { _, _ in shortcutAddedFeedback = false }
            .onChange(of: walletInitiatedConfigID) { _, _ in shortcutAddedFeedback = false }

            Section {
                ForEach(model.builtInIssuers, id: \.self) { issuer in
                    Text(issuer)
                        .textSelection(.enabled)
                }
            } header: {
                Text("Issuers in This Build")
            }

            Section {
                LabeledContent("Client ID", value: model.info.clientID)
                LabeledContent("Redirect URI", value: model.info.redirectURI.absoluteString)
                LabeledContent("Attestation issuer", value: model.info.providerIssuer.absoluteString)
                ForEach(model.info.providerRoots, id: \.self) { root in
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Attestation root (SHA-256)")
                        Text(DeveloperCertificate.fingerprint(root))
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }
                }
                Button("Copy These Values", systemImage: "doc.on.doc") {
                    UIPasteboard.general.string = walletValues
                }
            } header: {
                Text("This Wallet")
            } footer: {
                Text("Register these in the wallet allowlist of your Authrim deployment. Wallet attestations and key attestations of this build are signed under the same root.")
            }
            .textSelection(.enabled)
        }
        .navigationTitle("Developer")
        .navigationBarTitleDisplayMode(.inline)
        .task { model.load() }
        .sheet(isPresented: $isAdding) { AddDeveloperIssuerView() }
        .confirmationDialog(
            "Remove this issuer?", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
            titleVisibility: .visible, presenting: removing
        ) { entry in
            Button("Remove", role: .destructive) { remove(entry) }
        } message: { entry in
            Text("Credentials from \(entry.issuer) stay on this device, but Keyring no longer signs in with them or receives new ones.")
        }
        .alert("Could Not Change the List", isPresented: Binding(get: { failure != nil }, set: { if !$0 { failure = nil } })) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(failure ?? "")
        }
    }

    private var walletValues: String {
        var lines = [
            "client_id: \(model.info.clientID)",
            "redirect_uri: \(model.info.redirectURI.absoluteString)",
            "attestation issuer: \(model.info.providerIssuer.absoluteString)",
        ]
        for root in model.info.providerRoots {
            lines.append("attestation root sha256: \(DeveloperCertificate.fingerprint(root))")
        }
        return lines.joined(separator: "\n")
    }

    private func startWalletInitiated() {
        let trimmedIssuer = walletInitiatedIssuer.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedConfig = walletInitiatedConfigID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = try? IssuerMetadata.issuerURL(trimmedIssuer) else {
            failure = String(localized: "Enter a valid https issuer URL.")
            return
        }
        guard !trimmedConfig.isEmpty else {
            failure = String(localized: "Enter a credential configuration ID.")
            return
        }
        wallet.startWalletInitiatedIssuance(issuer: url, configurationId: trimmedConfig)
    }

    private func addWalletInitiatedShortcut() {
        let trimmedIssuer = walletInitiatedIssuer.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedConfig = walletInitiatedConfigID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = try? IssuerMetadata.issuerURL(trimmedIssuer) else {
            failure = String(localized: "Enter a valid https issuer URL.")
            return
        }
        guard !trimmedConfig.isEmpty else {
            failure = String(localized: "Enter a credential configuration ID.")
            return
        }
        if wallet.addWalletInitiatedShortcut(issuer: url, configurationId: trimmedConfig) != nil {
            shortcutAddedFeedback = true
        }
    }

    private func remove(_ entry: DeveloperIssuer) {
        Task {
            // Without a passcode there is no owner to ask, and `confirmDeviceOwner` would pass.
            guard appLock.canUseDeviceAuthentication else {
                failure = String(localized: "Set a device passcode to change this list.")
                return
            }
            guard await appLock.confirmDeviceOwner(reason: String(localized: "Remove a developer issuer")) else { return }
            do { try model.remove(entry) } catch { failure = error.localizedDescription }
        }
    }
}

/// Adds one issuer: its address, then its root from an https address or pasted as PEM. The root is
/// shown with its fingerprint before anything is stored, and the device owner confirms the change.
struct AddDeveloperIssuerView: View {
    private enum Source: Hashable {
        case address
        case pasted
    }

    @Environment(DeveloperIssuersModel.self) private var model
    @Environment(AppLock.self) private var appLock
    @Environment(\.dismiss) private var dismiss
    @State private var issuer = "https://"
    @State private var source = Source.address
    @State private var certificateAddress = "https://"
    @State private var pasted = ""
    @State private var certificate: DeveloperCertificate.Summary?
    @State private var isWorking = false
    @State private var failure: Text?

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("https://id.example.com", text: $issuer)
                        .keyboardType(.URL)
                        .textContentType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .disabled(isWorking)
                } header: {
                    Text("Issuer")
                } footer: {
                    Text("The address of your Authrim deployment, exactly as its credential issuer metadata states it.")
                }

                Section {
                    Picker("Root certificate", selection: $source) {
                        Text("From an Address").tag(Source.address)
                        Text("Paste").tag(Source.pasted)
                    }
                    .pickerStyle(.segmented)
                    switch source {
                    case .address:
                        TextField("https://example.com/vc-root.pem", text: $certificateAddress)
                            .keyboardType(.URL)
                            .textContentType(.URL)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    case .pasted:
                        TextEditor(text: $pasted)
                            .font(.caption.monospaced())
                            .frame(minHeight: 120)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                    Button("Read Certificate") { read() }
                } header: {
                    Text("Root Certificate")
                } footer: {
                    Text("The root of the deployment’s credential CA (the certificate `vc-ca-init` creates), as PEM or DER. An address is downloaded once, over https, without following redirects.")
                }
                .disabled(isWorking)
                .onChange(of: source) { certificate = nil }
                .onChange(of: certificateAddress) { certificate = nil }
                .onChange(of: pasted) { certificate = nil }

                if let certificate {
                    Section {
                        LabeledContent("Subject", value: certificate.subject)
                        VStack(alignment: .leading, spacing: 4) {
                            Text("SHA-256")
                            Text(DeveloperCertificate.grouped(certificate.fingerprint))
                                .font(.callout.monospaced())
                                .textSelection(.enabled)
                        }
                    } header: {
                        Text("Check Before Adding")
                    } footer: {
                        Text("Compare the fingerprint with the one your deployment’s setup printed. Keyring will accept what is signed under this certificate for the issuer above, and for no other issuer.")
                    }
                }

                if let failure {
                    Section {
                        Label { failure } icon: { Image(systemName: "exclamationmark.triangle.fill") }
                            .foregroundStyle(.orange)
                    }
                }
            }
            .navigationTitle("Add Issuer")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Add") { add() }
                        .disabled(certificate == nil || isWorking)
                }
            }
        }
    }

    private func read() {
        failure = nil
        certificate = nil
        do {
            _ = try model.checkedIssuer(issuer)
        } catch {
            failure = Self.message(error)
            return
        }
        switch source {
        case .pasted:
            do { certificate = try DeveloperCertificate.read(Data(pasted.utf8)) } catch { failure = Self.message(error) }
        case .address:
            isWorking = true
            let address = certificateAddress
            Task {
                defer { isWorking = false }
                do {
                    let fetched = try await model.fetchCertificate(from: address)
                    // The fields are disabled meanwhile; this also covers a change made another way.
                    guard source == .address, certificateAddress == address else { return }
                    certificate = fetched
                } catch {
                    failure = Self.message(error)
                }
            }
        }
    }

    private func add() {
        guard let certificate else { return }
        isWorking = true
        Task {
            defer { isWorking = false }
            // Without a passcode there is no owner to ask, and `confirmDeviceOwner` would pass.
            guard appLock.canUseDeviceAuthentication else {
                failure = Text("Set a device passcode to add an issuer.")
                return
            }
            guard await appLock.confirmDeviceOwner(reason: String(localized: "Add a developer issuer")) else { return }
            do {
                try model.add(issuer: issuer, certificate: certificate)
                dismiss()
            } catch {
                failure = Self.message(error)
            }
        }
    }

    private static func message(_ error: any Error) -> Text {
        if let problem = error as? DeveloperIssuerProblem { return Text(verbatim: problem.message) }
        if let wallet = error as? WalletError { return Text(wallet.message) }
        return Text(verbatim: error.localizedDescription)
    }
}

/// The switches of the EUDI reference issuer test mode. For interoperability testing, so they sit
/// in Developer and not in the main settings.
struct EUDITestSettingsSection: View {
    @AppStorage(EUDITestMode.enabledKey) private var isOn = EUDITestMode.isOnByDefault
    @AppStorage(EUDITestMode.pidKey) private var isPIDOn = true
    @AppStorage(EUDITestMode.pubEAAKey) private var isPubEAAOn = true
    @AppStorage(EUDITestMode.otherKey) private var isOtherOn = true

    var body: some View {
        Section {
            Toggle("EUDI Wallet (test)", isOn: $isOn)
            if isOn {
                // The three kinds belong to the switch above: indented, smaller, and the
                // separator starts at the indent so the group reads as one.
                Group {
                    Toggle("PID", isOn: $isPIDOn)
                    Toggle("PubEAA (EHIC, Health ID)", isOn: $isPubEAAOn)
                    Toggle("Other SD-JWT credentials", isOn: $isOtherOn)
                }
                .font(.subheadline)
                .padding(.leading, 20)
                .alignmentGuide(.listRowSeparatorLeading) { $0[.leading] + 20 }
            }
        } header: {
            Text("Test Issuers")
        } footer: {
            Text("Uses pinned certificates for the EUDI reference issuer only. The test trust policy does not verify the EUDI trusted list or certify the issuer. Certificate chains, signatures and expiry are still checked.")
        }
    }
}

