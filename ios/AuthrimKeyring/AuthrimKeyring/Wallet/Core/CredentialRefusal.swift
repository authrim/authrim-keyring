import Foundation

/// Reads the error bodies of the authorization and credential endpoints into `WalletError`s that the
/// screens can explain. Anything it does not recognise returns nil and keeps its generic handling.
nonisolated enum IssuerErrorResponse {
    /// Pushed authorization request: the identity scope is refused when the tenant has not enabled
    /// it (`invalid_scope`, worded like a scope that does not exist) or cannot be checked (503).
    static func authorization(_ response: WalletHTTPResponse) -> WalletError? {
        if response.status == 400, response.errorCode == "invalid_scope" { return .credentialNotOffered }
        if response.status == 503 || response.errorCode == "temporarily_unavailable" { return .issuerUnavailable }
        return nil
    }

    /// Credential endpoint refusals. The description of `invalid_credential_request` carries the reason.
    static func credential(_ response: WalletHTTPResponse) -> WalletError? {
        switch (response.status, response.errorCode) {
        case (400, "invalid_credential_request"?):
            let object = (try? JSONSerialization.jsonObject(with: response.data)) as? [String: Any]
            switch object?["error_description"] as? String {
            case "claims_changed": return .credentialRefused(.claimsChanged)
            case "not_eligible": return .credentialRefused(.notEligible)
            case "key_storage_insufficient": return .credentialRefused(.keyStorageInsufficient)
            default: return nil
            }
        case (400, "invalid_proof"?): return .credentialRefused(.invalidProof)
        case (424, _), (503, _): return .issuerUnavailable
        default: return nil
        }
    }

    /// 424 `temporarily_unavailable` leaves the access token usable: a short wait and the same request.
    static func isRetryable(_ response: WalletHTTPResponse) -> Bool {
        response.status == 424 && response.errorCode == "temporarily_unavailable"
    }
}

extension WalletError {
    /// Errors the wallet reports as they are, even after the token step. Wrapping them as "offer
    /// consumed" would tell the person to ask for a new offer when the real remedy is another try.
    var isIssuerDecision: Bool {
        switch self {
        case .credentialNotOffered, .issuerUnavailable, .credentialRefused, .authorizationDenied: true
        default: false
        }
    }
}
