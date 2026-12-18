import Foundation

/// Turns a claim whose value is a JSON object or array into text a person can read.
///
/// The wallet keeps every claim value as text, so a structured claim (an address, a list of
/// nationalities) arrives as its JSON. Only the presentation changes: the stored credential and what
/// is presented to a verifier are untouched. Anything that is not an object or array, cannot be read,
/// or is nested too deeply is shown exactly as the issuer wrote it.
nonisolated enum ClaimValueText {
    static let maxDepth = 4
    static let maxLength = 4_000

    static func readable(_ value: String) -> String {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let first = trimmed.first, first == "{" || first == "[", trimmed.utf8.count <= maxLength,
              let json = try? JSONSerialization.jsonObject(with: Data(trimmed.utf8)),
              let lines = lines(json, depth: 0), !lines.isEmpty
        else { return value }
        return lines.joined(separator: "\n")
    }

    /// `given_name` and `givenName` as "Given name". The issuer's own word is kept when it is neither.
    static func label(_ key: String) -> String {
        var words = ""
        for character in key {
            if character == "_" || character == "-" {
                words.append(" ")
            } else if character.isUppercase, let last = words.last, last.isLowercase {
                words.append(" ")
                words.append(contentsOf: character.lowercased())
            } else {
                words.append(character)
            }
        }
        let text = words.split(separator: " ").joined(separator: " ")
        guard let first = text.first else { return key }
        return first.uppercased() + text.dropFirst()
    }

    private static func scalar(_ value: Any) -> String? {
        switch value {
        case let text as String: return text
        case let number as NSNumber:
            // A JSON true/false is a number to Foundation; say it as the issuer did.
            if CFGetTypeID(number) == CFBooleanGetTypeID() { return number.boolValue ? "true" : "false" }
            return number.stringValue
        case is NSNull: return "–"
        default: return nil
        }
    }

    private static func lines(_ value: Any, depth: Int) -> [String]? {
        guard depth < maxDepth else { return nil }
        let indent = String(repeating: "  ", count: depth)
        if let array = value as? [Any] {
            let scalars = array.compactMap(scalar)
            // A list of plain values reads best on one line.
            if scalars.count == array.count { return array.isEmpty ? nil : [indent + scalars.joined(separator: ", ")] }
            var result: [String] = []
            for item in array {
                if let text = scalar(item) {
                    result.append(indent + text)
                } else {
                    guard let nested = lines(item, depth: depth + 1) else { return nil }
                    if !result.isEmpty { result.append("") }
                    result.append(contentsOf: nested)
                }
            }
            return result
        }
        if let object = value as? [String: Any] {
            var result: [String] = []
            for key in object.keys.sorted() {
                guard let item = object[key] else { continue }
                if let text = scalar(item) {
                    result.append("\(indent)\(label(key)): \(text)")
                } else if let array = item as? [Any], array.compactMap(scalar).count == array.count, !array.isEmpty {
                    result.append("\(indent)\(label(key)): \(array.compactMap(scalar).joined(separator: ", "))")
                } else {
                    guard let nested = lines(item, depth: depth + 1) else { return nil }
                    result.append("\(indent)\(label(key)):")
                    result.append(contentsOf: nested)
                }
            }
            return result
        }
        return nil
    }
}
