import CryptoKit
import Foundation

/// A single component of an OpenID4VP 1.0 section 7 Claims Path Pointer.
nonisolated enum DCQLClaimPathComponent: Hashable, Sendable {
    case key(String)
    case index(Int)
    case allElements

    static func parse(_ raw: [Any]) -> [DCQLClaimPathComponent]? {
        guard !raw.isEmpty else { return nil }
        var result: [DCQLClaimPathComponent] = []
        result.reserveCapacity(raw.count)
        for element in raw {
            if element is NSNull {
                result.append(.allElements)
            } else if let key = element as? String {
                result.append(.key(key))
            } else if let num = element as? NSNumber,
                      CFGetTypeID(num) != CFBooleanGetTypeID(),
                      num.doubleValue.rounded() == num.doubleValue,
                      num.intValue >= 0 {
                result.append(.index(num.intValue))
            } else {
                return nil
            }
        }
        return result
    }

    var displayLabel: String {
        switch self {
        case .key(let name): name
        case .index(let i): "[\(i)]"
        case .allElements: "[*]"
        }
    }
}

/// A single requested claim entry inside a DCQL credential query (`claims` array).
nonisolated struct DCQLClaimQuery: Sendable {
    let id: String?
    let path: [DCQLClaimPathComponent]
    /// Raw JSON-encoded allowed values (optional `values` filter in OpenID4VP 1.0 §6.3).
    let allowedValuesJSON: [String]?
    /// ISO/IEC 18013-5 / OpenID4VP 1.0 `intent_to_retain` flag for `mso_mdoc` claim queries.
    let intentToRetain: Bool?

    init(
        id: String?,
        path: [DCQLClaimPathComponent],
        allowedValuesJSON: [String]?,
        intentToRetain: Bool? = nil
    ) {
        self.id = id
        self.path = path
        self.allowedValuesJSON = allowedValuesJSON
        self.intentToRetain = intentToRetain
    }

    var displayPath: String {
        path.map(\.displayLabel).joined(separator: ".")
    }
}

/// A single claim row presented in the consent UI, identified by a byte-exact collision-free ID.
nonisolated struct DisclosedClaimRow: Identifiable, Sendable, Equatable {
    let id: String
    let label: String
    let willBeRetained: Bool
}

/// Result of matching a DCQL query's claim requirements against a stored SD-JWT VC or mdoc.
nonisolated struct SDJWTDisclosureSelection: Sendable {
    /// The exact raw disclosure strings to include (in original credential order, deduplicated).
    let disclosures: [String]
    /// Human-readable labels of the claims that will be shared with the verifier.
    let sharedClaimLabels: [String]
    /// Subset of `sharedClaimLabels` for which the verifier declared `intent_to_retain: true`.
    let retainedClaimLabels: Set<String>
    /// Byte-exact claim rows for consent UI rendering with per-claim retention flags.
    let sharedClaims: [DisclosedClaimRow]

    init(
        disclosures: [String],
        sharedClaimLabels: [String],
        retainedClaimLabels: Set<String> = [],
        sharedClaims: [DisclosedClaimRow]? = nil
    ) {
        self.disclosures = disclosures
        self.sharedClaimLabels = sharedClaimLabels
        self.retainedClaimLabels = retainedClaimLabels
        self.sharedClaims = sharedClaims ?? sharedClaimLabels.enumerated().map { idx, label in
            DisclosedClaimRow(
                id: "\(idx):" + Base64URL.encode(Data(label.utf8)),
                label: label,
                willBeRetained: retainedClaimLabels.contains(label))
        }
    }
}

/// Evaluates OpenID4VP 1.0 DCQL claim paths against an SD-JWT VC and selects the minimal set of
/// RFC 9901 disclosures required to satisfy the request (or all disclosures when `claims` is absent).
nonisolated enum SDJWTSelectiveDisclosure {
    /// Selects disclosures for `claims` (or all disclosures when `claims` is nil).
    /// Returns `nil` if the credential does not contain every requested claim path (or value).
    static func select(
        from sdJwt: String,
        claims: [DCQLClaimQuery]?,
        claimSets: [[String]]? = nil
    ) -> SDJWTDisclosureSelection? {
        guard let parsed = try? ParsedSDJWT(sdJwt),
              let parts = JWS.parse(parsed.issuerJWT)
        else { return nil }

        // OpenID4VP 1.0 §6.4.1: when `claims` is omitted, return only mandatory (non-selectively-disclosable)
        // claims in the issuer JWT payload — disclose zero selective disclosures.
        guard let claims else {
            let labels = parts.payload.keys
                .filter { !SDJWTVerifier.hiddenClaims.contains($0) }
                .sorted()
            return SDJWTDisclosureSelection(disclosures: [], sharedClaimLabels: labels)
        }

        guard let tree = buildTree(payload: parts.payload, disclosures: parsed.disclosures) else {
            return nil
        }

        // If `claim_sets` is present, pick the first set whose referenced claim IDs are all satisfied.
        let activeClaims: [DCQLClaimQuery]
        if let claimSets, !claimSets.isEmpty {
            let byID = Dictionary(uniqueKeysWithValues: claims.compactMap { q in q.id.map { ($0, q) } })
            guard let matchedSet = claimSets.first(where: { ids in
                let subset = ids.compactMap { byID[$0] }
                guard subset.count == ids.count else { return false }
                return match(claims: subset, in: tree) != nil
            }) else {
                return nil
            }
            activeClaims = matchedSet.compactMap { byID[$0] }
        } else {
            activeClaims = claims
        }

        guard let selectedSet = match(claims: activeClaims, in: tree) else { return nil }
        // Preserve original disclosure order from the issued SD-JWT.
        let ordered = parsed.disclosures.filter { selectedSet.contains($0) }
        let labels = activeClaims.map(\.displayPath)
        return SDJWTDisclosureSelection(disclosures: ordered, sharedClaimLabels: labels)
    }

    // MARK: - Resolution tree

    private enum DisclosureEntry {
        case objectMember(raw: String, name: String, value: Any)
        case arrayElement(raw: String, value: Any)
    }

    private indirect enum Node {
        /// A JSON object: maps claim name → child node, plus `requiredDisclosure` if this object itself came from a disclosure.
        case object([String: Node], requiredDisclosure: String?)
        /// A JSON array: elements in order, plus `requiredDisclosure` if this array itself came from a disclosure.
        case array([Node], requiredDisclosure: String?)
        /// A JSON scalar (String, Number, Bool, Null), plus `requiredDisclosure` if it came from a disclosure.
        case scalar(Any, requiredDisclosure: String?)

        var requiredDisclosure: String? {
            switch self {
            case .object(_, let d), .array(_, let d), .scalar(_, let d): d
            }
        }

        /// Collects all disclosures needed to reveal this node AND everything inside it.
        func collectAllDisclosures(into out: inout Set<String>) {
            if let d = requiredDisclosure { out.insert(d) }
            switch self {
            case .object(let map, _):
                for child in map.values { child.collectAllDisclosures(into: &out) }
            case .array(let elements, _):
                for element in elements { element.collectAllDisclosures(into: &out) }
            case .scalar:
                break
            }
        }
    }

    private static func buildTree(payload: [String: Any], disclosures: [String]) -> Node? {
        var byDigest: [String: DisclosureEntry] = [:]
        for raw in disclosures {
            let digest = Base64URL.encode(Data(SHA256.hash(data: Data(raw.utf8))))
            guard let data = Base64URL.decode(raw),
                  let array = (try? JSONSerialization.jsonObject(with: data)) as? [Any],
                  array.count == 2 || array.count == 3,
                  array[0] is String
            else { continue }
            if array.count == 3, let name = array[1] as? String {
                byDigest[digest] = .objectMember(raw: raw, name: name, value: array[2])
            } else if array.count == 2 {
                byDigest[digest] = .arrayElement(raw: raw, value: array[1])
            }
        }
        var visited = Set<String>()
        return resolveValue(payload, requiredDisclosure: nil, byDigest: byDigest, visited: &visited, depth: 0)
    }

    private static func resolveValue(
        _ value: Any,
        requiredDisclosure: String?,
        byDigest: [String: DisclosureEntry],
        visited: inout Set<String>,
        depth: Int
    ) -> Node? {
        guard depth <= 16 else { return nil }
        if let dict = value as? [String: Any] {
            var members: [String: Node] = [:]
            for (k, v) in dict where k != "_sd" && k != "_sd_alg" {
                if let child = resolveValue(v, requiredDisclosure: nil, byDigest: byDigest, visited: &visited, depth: depth + 1) {
                    members[k] = child
                }
            }
            if let sdList = dict["_sd"] as? [String] {
                for digest in sdList {
                    guard !visited.contains(digest),
                          case .objectMember(let raw, let name, let memberVal) = byDigest[digest]
                    else { continue }
                    visited.insert(digest)
                    if let child = resolveValue(memberVal, requiredDisclosure: raw, byDigest: byDigest, visited: &visited, depth: depth + 1) {
                        members[name] = child
                    }
                }
            }
            return .object(members, requiredDisclosure: requiredDisclosure)
        }
        if let array = value as? [Any] {
            var elements: [Node] = []
            for item in array {
                if let placeholder = item as? [String: Any],
                   placeholder.count == 1,
                   let digest = placeholder["..."] as? String {
                    guard !visited.contains(digest),
                          case .arrayElement(let raw, let elemVal) = byDigest[digest]
                    else { continue }
                    visited.insert(digest)
                    if let child = resolveValue(elemVal, requiredDisclosure: raw, byDigest: byDigest, visited: &visited, depth: depth + 1) {
                        elements.append(child)
                    }
                } else if let child = resolveValue(item, requiredDisclosure: nil, byDigest: byDigest, visited: &visited, depth: depth + 1) {
                    elements.append(child)
                }
            }
            return .array(elements, requiredDisclosure: requiredDisclosure)
        }
        return .scalar(value, requiredDisclosure: requiredDisclosure)
    }

    // MARK: - Path traversal

    private static func match(claims: [DCQLClaimQuery], in root: Node) -> Set<String>? {
        var selected = Set<String>()
        for claim in claims {
            var matchedAny = false
            var claimDisclosures = Set<String>()
            traverse(
                node: root,
                path: claim.path[...],
                ancestors: [],
                allowedValues: claim.allowedValuesJSON,
                matchedAny: &matchedAny,
                disclosures: &claimDisclosures
            )
            guard matchedAny else { return nil }
            selected.formUnion(claimDisclosures)
        }
        return selected
    }

    private static func traverse(
        node: Node,
        path: ArraySlice<DCQLClaimPathComponent>,
        ancestors: [String],
        allowedValues: [String]?,
        matchedAny: inout Bool,
        disclosures: inout Set<String>
    ) {
        var chain = ancestors
        if let d = node.requiredDisclosure { chain.append(d) }

        guard let head = path.first else {
            if let allowedValues, !matchesAllowedValues(node: node, allowedValues: allowedValues) {
                return
            }
            matchedAny = true
            disclosures.formUnion(chain)
            // If the matched target itself is a container, disclose its full subtree.
            node.collectAllDisclosures(into: &disclosures)
            return
        }

        let tail = path.dropFirst()
        switch (head, node) {
        case (.key(let name), .object(let members, _)):
            if let child = members[name] {
                traverse(
                    node: child, path: tail, ancestors: chain, allowedValues: allowedValues,
                    matchedAny: &matchedAny, disclosures: &disclosures)
            }
        case (.index(let idx), .array(let elements, _)):
            if elements.indices.contains(idx) {
                traverse(
                    node: elements[idx], path: tail, ancestors: chain, allowedValues: allowedValues,
                    matchedAny: &matchedAny, disclosures: &disclosures)
            }
        case (.allElements, .array(let elements, _)):
            for element in elements {
                traverse(
                    node: element, path: tail, ancestors: chain, allowedValues: allowedValues,
                    matchedAny: &matchedAny, disclosures: &disclosures)
            }
        default:
            break
        }
    }

    private static func matchesAllowedValues(node: Node, allowedValues: [String]) -> Bool {
        guard case .scalar(let value, _) = node,
              let canonical = canonicalScalarJSON(value)
        else { return false }
        return allowedValues.contains(canonical)
    }

    static func canonicalScalarJSON(_ value: Any) -> String? {
        guard let data = try? JSONSerialization.data(withJSONObject: [value], options: [.sortedKeys]),
              let text = String(data: data, encoding: .utf8)
        else { return nil }
        return text
    }

    private static func disclosureClaimName(_ raw: String) -> String? {
        guard let data = Base64URL.decode(raw),
              let array = (try? JSONSerialization.jsonObject(with: data)) as? [Any],
              array.count == 3,
              let name = array[1] as? String
        else { return nil }
        return name
    }
}
