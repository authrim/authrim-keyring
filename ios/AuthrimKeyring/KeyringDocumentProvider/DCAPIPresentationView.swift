import IdentityDocumentServices
import IdentityDocumentServicesUI
import SwiftUI

@available(iOS 27.3, *)
struct DCAPIPresentationView: View {
    let context: OpenID4VPRawRequestContext

    @State private var phase: Phase = .loading

    enum Phase {
        case loading
        case ready(HAIPDCAPIPresentationRequest)
        case sending(HAIPDCAPIPresentationRequest)
        case failed(title: String, message: String, detail: String?)
    }

    var body: some View {
        NavigationStack {
            content
                .navigationTitle("Share Credential")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") { context.cancel() }
                            .disabled(isSending)
                    }
                }
        }
        .task { loadRequest() }
    }

    private var isSending: Bool {
        if case .sending = phase { return true }
        return false
    }

    @ViewBuilder
    private var content: some View {
        switch phase {
        case .loading:
            ProgressView("Checking the request…")
                .frame(maxWidth: .infinity, maxHeight: .infinity)

        case .ready(let request):
            form(request, isSending: false)

        case .sending(let request):
            form(request, isSending: true)

        case .failed(let title, let message, let detail):
            VStack(spacing: 16) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.system(size: 44))
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
                Text(title)
                    .font(.headline)
                Text(message)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                if let detail, !detail.isEmpty {
                    Text(detail)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }
                Button("Close") { context.cancel() }
                    .buttonStyle(.borderedProminent)
            }
            .padding()
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private func form(_ request: HAIPDCAPIPresentationRequest, isSending: Bool) -> some View {
        Form {
            Section("Website") {
                LabeledContent("Origin", value: request.origin)
                LabeledContent(
                    "Protocol",
                    value: request.exchangeProtocol == .unsignedV1 ? "Unsigned (Web Origin)" : "Signed (X.509)")
            }
            ForEach(request.answers) { answer in
                Section {
                    LabeledContent("Credential", value: answer.credential.credentialName)
                    LabeledContent("Issuer", value: answer.credential.issuer.host ?? answer.credential.issuer.absoluteString)
                    if answer.candidates.count > 1 {
                        Picker("Use Credential", selection: Binding(
                            get: { answer.credential.id },
                            set: { id in
                                if let chosen = answer.candidates.first(where: { $0.id == id }) {
                                    phase = .ready(request.answering(queryID: answer.queryID, with: chosen))
                                }
                            }
                        )) {
                            ForEach(answer.candidates) { candidate in
                                Text("\(candidate.credentialName) (\(candidate.issuer.host ?? candidate.issuer.absoluteString))").tag(candidate.id)
                            }
                        }
                    }
                    if answer.selection.sharedClaims.isEmpty {
                        Text("No additional attributes requested.")
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(answer.selection.sharedClaims) { claim in
                            HStack {
                                Text(claim.label)
                                Spacer()
                                if claim.willBeRetained {
                                    Text("May be retained")
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                } header: {
                    Text("Information to Share")
                }
            }
            Section {
                Button {
                    send(request)
                } label: {
                    if isSending {
                        HStack {
                            Spacer()
                            ProgressView()
                            Spacer()
                        }
                    } else {
                        Text("Share")
                            .frame(maxWidth: .infinity)
                            .fontWeight(.semibold)
                    }
                }
                .disabled(isSending)
            }
        }
    }

    private func makeClient() -> HAIPDCAPIPresentationClient {
        let roots: [Data] = [
            Bundle.main.object(forInfoDictionaryKey: "AUTHRIM_ROOT_1") as? String,
            Bundle.main.object(forInfoDictionaryKey: "AUTHRIM_ROOT_2") as? String,
            Bundle.main.object(forInfoDictionaryKey: "AUTHRIM_ROOT_3") as? String,
        ]
        .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
        .filter { !$0.isEmpty && !$0.contains("$(") }
        .compactMap { Data(base64Encoded: $0) }
        let developerStore = KeychainDeveloperIssuerStore()
        let entries = (try? developerStore.loadAll()) ?? []
        let registry = DeveloperIssuerRegistry(entries)
        return HAIPDCAPIPresentationClient(roots: roots, developerIssuers: registry)
    }

    private func mapProtocol(_ identifier: OpenID4VPExchangeProtocolIdentifier) -> HAIPDCAPIProtocol {
        switch identifier {
        case .unsignedV1: .unsignedV1
        case .signedV1: .signedV1
        case .multisignedV1: .multisignedV1
        @unknown default: .signedV1
        }
    }

    private func loadRequest() {
        do {
            let credentials = try KeychainCredentialStore().loadAll()
            let client = makeClient()
            let request = try client.preview(
                requestData: context.requestData,
                exchangeProtocol: mapProtocol(context.exchangeProtocol),
                originURL: context.requestingWebsiteOrigin,
                credentials: credentials)
            phase = .ready(request)
        } catch let error as WalletError {
            phase = failedPhase(from: error)
        } catch {
            phase = .failed(
                title: "Request Rejected",
                message: "The presentation request could not be processed.",
                detail: error.localizedDescription)
        }
    }

    private func send(_ request: HAIPDCAPIPresentationRequest) {
        phase = .sending(request)
        let client = makeClient()
        Task.detached(priority: .userInitiated) {
            do {
                let responseData = try client.present(request)
                await MainActor.run {
                    context.sendResponse(.init(responseData: responseData))
                }
            } catch let error as WalletError {
                await MainActor.run {
                    phase = failedPhase(from: error)
                }
            } catch {
                await MainActor.run {
                    phase = .failed(
                        title: "Could Not Share",
                        message: "Signing or encrypting the credential failed.",
                        detail: error.localizedDescription)
                }
            }
        }
    }

    private func failedPhase(from error: WalletError) -> Phase {
        switch error {
        case .untrustedVerifier(let detail):
            return .failed(
                title: "Untrusted Verifier",
                message: "This website could not be verified as a trusted verifier.",
                detail: detail)
        case .noMatchingCredential:
            return .failed(
                title: "No Matching Credential",
                message: "You do not have a credential that satisfies this request.",
                detail: nil)
        case .invalidRequest(let detail):
            return .failed(
                title: "Invalid Request",
                message: "The presentation request is malformed or has expired.",
                detail: detail)
        default:
            return .failed(
                title: "Request Rejected",
                message: "The presentation could not be completed.",
                detail: "\(error)")
        }
    }
}
