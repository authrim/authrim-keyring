import SwiftUI

/// Drives a general OpenID4VP 1.0 + HAIP 1.0 (`direct_post.jwt`) presentation flow: fetch & verify
/// the request object, display requested credentials and claims, approve with Face ID / passcode,
/// and post the encrypted response.
@MainActor
@Observable
final class HAIPPresentationFlow {
    enum Phase {
        case loading
        case ready(HAIPPresentationRequest)
        case sending(HAIPPresentationRequest)
        case done(URL?)
        case failed(WalletError, request: HAIPPresentationRequest?)
    }

    let link: String
    private(set) var phase = Phase.loading
    private var hasStarted = false

    init(link: String) { self.link = link }

    var isBusy: Bool {
        switch phase {
        case .loading, .sending: true
        default: false
        }
    }

    var isDone: Bool {
        if case .done = phase { true } else { false }
    }

    func start(using wallet: WalletModel) async {
        guard !hasStarted else { return }
        hasStarted = true
        await load(using: wallet)
    }

    private func load(using wallet: WalletModel) async {
        phase = .loading
        guard let client = wallet.haipPresentation else {
            phase = .failed(.unsupportedIssuerCertificateTrust, request: nil)
            return
        }
        do {
            let request = try await client.preview(link: link, credentials: wallet.credentials)
            phase = .ready(request)
        } catch {
            phase = .failed(Self.walletError(error), request: nil)
        }
    }

    func approve(_ request: HAIPPresentationRequest, using wallet: WalletModel) async {
        guard case .ready = phase, let client = wallet.haipPresentation else { return }
        for answer in request.answers {
            if let blocked = wallet.blockingError(for: answer.credential) {
                phase = .failed(blocked, request: nil)
                return
            }
        }
        phase = .sending(request)
        do {
            let redirect = try await client.present(request)
            phase = .done(redirect)
        } catch {
            phase = .failed(Self.walletError(error), request: request)
        }
    }

    func retry(using wallet: WalletModel) async {
        guard case .failed(let error, let request) = phase else { return }
        if let request, error.canRetry, (request.expiresAt.map { $0 > .now } ?? true) {
            phase = .ready(request)
        } else {
            await load(using: wallet)
        }
    }

    func choose(queryID: String, credential: StoredCredential) {
        guard case .ready(let request) = phase else { return }
        phase = .ready(request.answering(queryID: queryID, with: credential))
    }

    private static func walletError(_ error: Error) -> WalletError {
        (error as? WalletError) ?? .network(error.localizedDescription)
    }
}

struct HAIPPresentationView: View {
    @Environment(WalletModel.self) private var wallet
    @Environment(\.openURL) private var openURL
    @State private var flow: HAIPPresentationFlow
    let showsCancel: Bool
    let onClose: () -> Void

    init(link: String, showsCancel: Bool, onClose: @escaping () -> Void) {
        _flow = State(initialValue: HAIPPresentationFlow(link: link))
        self.showsCancel = showsCancel
        self.onClose = onClose
    }

    var body: some View {
        content
            .navigationTitle("Share Credential")
            .navigationBarTitleDisplayMode(.inline)
            .navigationBarBackButtonHidden(flow.isBusy || flow.isDone)
            .interactiveDismissDisabled(flow.isBusy)
            .toolbar {
                if showsCancel && !flow.isBusy && !flow.isDone {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel", action: onClose)
                    }
                }
            }
            .task { await flow.start(using: wallet) }
            .onChange(of: flow.isDone) { _, done in
                if done, case .done(let redirect) = flow.phase, let redirect {
                    openURL(redirect)
                    onClose()
                }
            }
    }

    @ViewBuilder
    private var content: some View {
        switch flow.phase {
        case .loading:
            ProgressView("Checking the request…")
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        case .ready(let request):
            form(request, isSending: false)
        case .sending(let request):
            form(request, isSending: true)
        case .done(let redirect):
            if redirect != nil {
                ProgressView("Returning to the verifier…")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                VStack(spacing: 16) {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.system(size: 52))
                        .foregroundStyle(.green)
                        .accessibilityHidden(true)
                    Text("Credential Shared")
                        .font(.title2.weight(.semibold))
                    Text("Your selected claims were sent securely.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                    Button("Done", action: onClose)
                        .buttonStyle(.borderedProminent)
                        .padding(.top, 8)
                }
                .padding()
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        case .failed(let error, _):
            let copy = Self.errorCopy(for: error)
            VStack(spacing: 16) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.system(size: 44))
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
                Text(copy.title)
                    .font(.headline)
                Text(copy.message)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                if let detail = error.detail {
                    Text(detail)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }
                if error.canRetry {
                    Button("Try Again") { Task { await flow.retry(using: wallet) } }
                        .buttonStyle(.borderedProminent)
                }
                Button("Close", action: onClose)
            }
            .padding()
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private func form(_ request: HAIPPresentationRequest, isSending: Bool) -> some View {
        Form {
            Section("Verifier") {
                LabeledContent("Host", value: request.verifierHost)
            }
            ForEach(request.answers) { answer in
                Section {
                    LabeledContent("Credential", value: answer.credential.credentialName)
                    LabeledContent("Issuer", value: answer.credential.issuer.walletHost)
                    if answer.candidates.count > 1 {
                        Picker("Use Credential", selection: Binding(
                            get: { answer.credential.id },
                            set: { id in
                                if let chosen = answer.candidates.first(where: { $0.id == id }) {
                                    flow.choose(queryID: answer.queryID, credential: chosen)
                                }
                            }
                        )) {
                            ForEach(answer.candidates) { candidate in
                                Text("\(candidate.credentialName) (\(candidate.issuer.walletHost))").tag(candidate.id)
                            }
                        }
                    }
                    if !answer.selection.sharedClaims.isEmpty {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("Claims to Share")
                                .font(.footnote.weight(.semibold))
                                .foregroundStyle(.secondary)
                            ForEach(answer.selection.sharedClaims) { claim in
                                HStack(alignment: .firstTextBaseline) {
                                    Label(claim.label, systemImage: "checkmark.circle")
                                        .font(.subheadline)
                                    if claim.willBeRetained {
                                        Spacer()
                                        Text("Will be retained")
                                            .font(.caption)
                                            .foregroundStyle(.orange)
                                    }
                                }
                            }
                            if answer.selection.sharedClaims.contains(where: \.willBeRetained) {
                                Text("Marked claims may be stored by \(request.verifierHost) after verification.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .padding(.top, 2)
                            }
                        }
                        .padding(.vertical, 2)
                    }
                } header: {
                    Text(request.answers.count > 1 ? answer.queryID : "Credential")
                }
            }
            Section {
                Button {
                    Task { await flow.approve(request, using: wallet) }
                } label: {
                    if isSending {
                        ProgressView()
                            .frame(maxWidth: .infinity)
                    } else {
                        Text("Share")
                            .frame(maxWidth: .infinity)
                    }
                }
                .disabled(isSending)
            } footer: {
                Text("Only the listed claims will be shared with \(request.verifierHost).")
            }
        }
    }

    private static func errorCopy(for error: WalletError) -> (title: LocalizedStringKey, message: LocalizedStringKey) {
        switch error {
        case .notAPresentationRequest:
            return (
                "Invalid Presentation Request",
                "This link does not contain a valid credential presentation request."
            )
        case .untrustedVerifier:
            return (
                "Request Rejected",
                "The verifier could not be verified, so nothing was sent."
            )
        case .invalidRequest:
            return (
                "Request Rejected",
                "The presentation request is malformed or has expired."
            )
        case .noMatchingCredential:
            return (
                "No Matching Credential",
                "You do not have a credential on this iPhone that satisfies this request."
            )
        case .credentialStatus(let status):
            switch status {
            case .suspended:
                return (
                    "Credential Suspended",
                    "The credential that answers this request is currently suspended by its issuer, so Keyring did not use it."
                )
            default:
                return (
                    "Credential Revoked",
                    "The credential that answers this request has been revoked by its issuer, so Keyring did not use it."
                )
            }
        case .presentationRefused:
            return (
                "Presentation Not Accepted",
                "The verifier did not accept the presentation response. Start a new request and try again."
            )
        default:
            return (error.title, error.message)
        }
    }
}
