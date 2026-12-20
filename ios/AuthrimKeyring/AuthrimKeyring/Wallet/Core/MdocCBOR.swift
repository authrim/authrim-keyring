import CryptoKit
import Foundation

/// Deterministic RFC 8949 CBOR value representation for ISO/IEC 18013-5 `mso_mdoc`
/// and RFC 9052 `COSE_Sign1` / `COSE_Key`.
nonisolated enum CBORValue: Sendable, Equatable, Hashable {
    case unsigned(UInt64)
    case negative(Int64) // actual value (< 0), e.g. -7 for COSE ES256
    case bytes(Data)
    case text(String)
    case array([CBORValue])
    case map([(CBORValue, CBORValue)])
    case tag(UInt64, Box)
    case bool(Bool)
    case null
    case double(Double)

    nonisolated final class Box: Sendable, Equatable, Hashable {
        let value: CBORValue
        /// Exact received bytes of a CBOR tag item when decoded from wire bytes,
        /// preserved verbatim for ISO 18013-5 digest verification and DeviceResponse emission.
        let rawEncodedTagBytes: Data?
        init(_ value: CBORValue, rawEncodedTagBytes: Data? = nil) {
            self.value = value
            self.rawEncodedTagBytes = rawEncodedTagBytes
        }
        static func == (lhs: Box, rhs: Box) -> Bool { lhs.value == rhs.value }
        func hash(into hasher: inout Hasher) { hasher.combine(value) }
    }

    func hash(into hasher: inout Hasher) {
        switch self {
        case .unsigned(let u): hasher.combine(0); hasher.combine(u)
        case .negative(let n): hasher.combine(1); hasher.combine(n)
        case .bytes(let d): hasher.combine(2); hasher.combine(d)
        case .text(let s): hasher.combine(3); hasher.combine(Data(s.utf8))
        case .array(let a): hasher.combine(4); hasher.combine(a)
        case .map(let m):
            hasher.combine(5)
            hasher.combine(m.count)
            // Order-independent hash so CBOR maps with identical key-value pairs in different order
            // hash identically (required for duplicate map-valued key detection).
            var combined: Int = 0
            for (k, v) in m {
                var entryHasher = Hasher()
                entryHasher.combine(k)
                entryHasher.combine(v)
                combined ^= entryHasher.finalize()
            }
            hasher.combine(combined)
        case .tag(let t, let b): hasher.combine(6); hasher.combine(t); hasher.combine(b)
        case .bool(let b): hasher.combine(7); hasher.combine(b)
        case .null: hasher.combine(8)
        case .double(let d):
            hasher.combine(9)
            hasher.combine(d.isNaN ? UInt64.max : (d == 0 ? 0 : d.bitPattern))
        }
    }

    static func tagged(_ number: UInt64, _ value: CBORValue) -> CBORValue {
        .tag(number, Box(value))
    }

    static func int(_ value: Int) -> CBORValue {
        value >= 0 ? .unsigned(UInt64(value)) : .negative(Int64(value))
    }

    static func == (lhs: CBORValue, rhs: CBORValue) -> Bool {
        switch (lhs, rhs) {
        case (.unsigned(let a), .unsigned(let b)): return a == b
        case (.negative(let a), .negative(let b)): return a == b
        case (.bytes(let a), .bytes(let b)): return a == b
        case (.text(let a), .text(let b)): return a.utf8.elementsEqual(b.utf8)
        case (.array(let a), .array(let b)): return a == b
        case (.map(let a), .map(let b)):
            guard a.count == b.count else { return false }
            var remaining = b
            for (ka, va) in a {
                guard let idx = remaining.firstIndex(where: { $0.0 == ka && $0.1 == va }) else {
                    return false
                }
                remaining.remove(at: idx)
            }
            return true
        case (.tag(let t1, let v1), .tag(let t2, let v2)): return t1 == t2 && v1 == v2
        case (.bool(let a), .bool(let b)): return a == b
        case (.null, .null): return true
        case (.double(let a), .double(let b)): return (a.isNaN && b.isNaN) || a == b
        default: return false
        }
    }

    // MARK: Accessors

    var uint64Value: UInt64? {
        if case .unsigned(let u) = self { return u }
        return nil
    }

    var intValue: Int64? {
        switch self {
        case .unsigned(let u) where u <= UInt64(Int64.max): return Int64(u)
        case .negative(let n): return n
        default: return nil
        }
    }

    var bytesValue: Data? {
        if case .bytes(let data) = self { return data }
        return nil
    }

    var textValue: String? {
        if case .text(let s) = self { return s }
        return nil
    }

    var arrayValue: [CBORValue]? {
        if case .array(let items) = self { return items }
        return nil
    }

    var mapEntries: [(CBORValue, CBORValue)]? {
        if case .map(let entries) = self { return entries }
        return nil
    }

    func unwrappedTag(_ expected: UInt64? = nil) -> CBORValue {
        if case .tag(let number, let box) = self {
            if expected == nil || expected == number {
                return box.value
            }
        }
        return self
    }

    func requiredTag(_ expected: UInt64) -> CBORValue? {
        guard case .tag(let number, let box) = self, number == expected else { return nil }
        return box.value
    }

    subscript(_ key: UInt64) -> CBORValue? {
        mapEntries?.first { $0.0 == .unsigned(key) }?.1
    }

    subscript(key: String) -> CBORValue? {
        guard case .map(let entries) = self else { return nil }
        return entries.first(where: { $0.0 == .text(key) })?.1
    }

    subscript(key: Int) -> CBORValue? {
        guard case .map(let entries) = self else { return nil }
        let target = CBORValue.int(key)
        return entries.first(where: { $0.0 == target })?.1
    }
}

nonisolated enum CBORError: Error, Equatable, Sendable {
    case unexpectedEndOfData
    case unsupportedAdditionalInfo(UInt8)
    case invalidUTF8
    case trailingData
    case nestingTooDeep
    case invalidStructure(String)
}

// MARK: - Encoder

nonisolated enum CBOREncoder {
    static func encode(_ value: CBORValue) -> Data {
        var out = Data()
        encode(value, into: &out)
        return out
    }

    private static func encode(_ value: CBORValue, into out: inout Data) {
        switch value {
        case .unsigned(let u):
            writeHead(major: 0, value: u, into: &out)
        case .negative(let n):
            // CBOR major type 1 encodes -1 - arg
            let arg = UInt64(bitPattern: -(n &+ 1))
            writeHead(major: 1, value: arg, into: &out)
        case .bytes(let data):
            writeHead(major: 2, value: UInt64(data.count), into: &out)
            out.append(data)
        case .text(let string):
            let utf8 = Data(string.utf8)
            writeHead(major: 3, value: UInt64(utf8.count), into: &out)
            out.append(utf8)
        case .array(let items):
            writeHead(major: 4, value: UInt64(items.count), into: &out)
            for item in items { encode(item, into: &out) }
        case .map(let entries):
            // Deterministic CBOR (RFC 8949 §4.2.1): sort keys by byte-wise lexicographic order.
            let encoded = entries.map { (encode($0.0), encode($0.1)) }
                .sorted { lhs, rhs in
                    lhs.0.lexicographicallyPrecedes(rhs.0)
                }
            writeHead(major: 5, value: UInt64(encoded.count), into: &out)
            for (k, v) in encoded {
                out.append(k)
                out.append(v)
            }
        case .tag(let number, let box):
            if let raw = box.rawEncodedTagBytes {
                out.append(raw)
            } else {
                writeHead(major: 6, value: number, into: &out)
                encode(box.value, into: &out)
            }
        case .bool(let flag):
            out.append(flag ? 0xf5 : 0xf4)
        case .null:
            out.append(0xf6)
        case .double(let d):
            out.append(0xfb)
            var bits = d.bitPattern.bigEndian
            withUnsafeBytes(of: &bits) { out.append(contentsOf: $0) }
        }
    }

    private static func writeHead(major: UInt8, value: UInt64, into out: inout Data) {
        let prefix = major << 5
        if value < 24 {
            out.append(prefix | UInt8(value))
        } else if value <= UInt64(UInt8.max) {
            out.append(prefix | 24)
            out.append(UInt8(value))
        } else if value <= UInt64(UInt16.max) {
            out.append(prefix | 25)
            var v = UInt16(value).bigEndian
            withUnsafeBytes(of: &v) { out.append(contentsOf: $0) }
        } else if value <= UInt64(UInt32.max) {
            out.append(prefix | 26)
            var v = UInt32(value).bigEndian
            withUnsafeBytes(of: &v) { out.append(contentsOf: $0) }
        } else {
            out.append(prefix | 27)
            var v = value.bigEndian
            withUnsafeBytes(of: &v) { out.append(contentsOf: $0) }
        }
    }
}

// MARK: - Decoder

nonisolated struct CBORDecoder {
    private let bytes: [UInt8]
    private var offset: Int = 0
    private static let maxDepth = 64

    static func decode(_ data: Data) throws -> CBORValue {
        var decoder = CBORDecoder(bytes: Array(data))
        let value = try decoder.readValue(depth: 0)
        guard decoder.offset == decoder.bytes.count else { throw CBORError.trailingData }
        return value
    }

    private mutating func readByte() throws -> UInt8 {
        guard offset < bytes.count else { throw CBORError.unexpectedEndOfData }
        defer { offset += 1 }
        return bytes[offset]
    }

    private mutating func readBytes(_ count: Int) throws -> Data {
        guard count >= 0, offset + count <= bytes.count else { throw CBORError.unexpectedEndOfData }
        let slice = bytes[offset..<(offset + count)]
        offset += count
        return Data(slice)
    }

    private mutating func readArg(_ info: UInt8) throws -> UInt64 {
        if info < 24 { return UInt64(info) }
        switch info {
        case 24: return UInt64(try readByte())
        case 25:
            let data = try readBytes(2)
            return UInt64(data[0]) << 8 | UInt64(data[1])
        case 26:
            let data = try readBytes(4)
            return UInt64(data[0]) << 24 | UInt64(data[1]) << 16 | UInt64(data[2]) << 8 | UInt64(data[3])
        case 27:
            let data = try readBytes(8)
            var v: UInt64 = 0
            for b in data { v = (v << 8) | UInt64(b) }
            return v
        default:
            throw CBORError.unsupportedAdditionalInfo(info)
        }
    }

    private mutating func readValue(depth: Int) throws -> CBORValue {
        guard depth < Self.maxDepth else { throw CBORError.nestingTooDeep }
        let initial = try readByte()
        let major = initial >> 5
        let info = initial & 0x1f

        switch major {
        case 0:
            return .unsigned(try readArg(info))
        case 1:
            let arg = try readArg(info)
            guard arg <= UInt64(Int64.max) else { throw CBORError.invalidStructure("Negative integer overflow") }
            return .negative(-1 &- Int64(bitPattern: arg))
        case 2:
            if info == 31 {
                var combined = Data()
                while true {
                    guard offset < bytes.count else { throw CBORError.unexpectedEndOfData }
                    let chunkInitial = bytes[offset]
                    if chunkInitial == 0xff { offset += 1; break }
                    guard (chunkInitial >> 5) == 2, (chunkInitial & 0x1f) != 31 else {
                        throw CBORError.invalidStructure("Indefinite bstr chunks must be definite-length bstr")
                    }
                    guard case .bytes(let chunk) = try readValue(depth: depth + 1) else {
                        throw CBORError.invalidStructure("Non-bytes chunk in indefinite bstr")
                    }
                    combined.append(chunk)
                }
                return .bytes(combined)
            }
            let len = try readArg(info)
            guard len <= UInt64(bytes.count - offset) else { throw CBORError.unexpectedEndOfData }
            return .bytes(try readBytes(Int(len)))
        case 3:
            if info == 31 {
                var combined = ""
                while true {
                    guard offset < bytes.count else { throw CBORError.unexpectedEndOfData }
                    let chunkInitial = bytes[offset]
                    if chunkInitial == 0xff { offset += 1; break }
                    guard (chunkInitial >> 5) == 3, (chunkInitial & 0x1f) != 31 else {
                        throw CBORError.invalidStructure("Indefinite tstr chunks must be definite-length tstr")
                    }
                    guard case .text(let chunk) = try readValue(depth: depth + 1) else {
                        throw CBORError.invalidStructure("Non-text chunk in indefinite tstr")
                    }
                    combined += chunk
                }
                return .text(combined)
            }
            let len = try readArg(info)
            guard len <= UInt64(bytes.count - offset) else { throw CBORError.unexpectedEndOfData }
            let data = try readBytes(Int(len))
            guard let string = String(data: data, encoding: .utf8) else { throw CBORError.invalidUTF8 }
            return .text(string)
        case 4:
            let maxCollectionEntries = 4_096
            var items: [CBORValue] = []
            if info == 31 {
                while true {
                    guard offset < bytes.count else { throw CBORError.unexpectedEndOfData }
                    if bytes[offset] == 0xff { offset += 1; break }
                    guard items.count < maxCollectionEntries else {
                        throw CBORError.invalidStructure("CBOR array too large")
                    }
                    items.append(try readValue(depth: depth + 1))
                }
            } else {
                let count = try readArg(info)
                guard count <= UInt64(maxCollectionEntries) else {
                    throw CBORError.invalidStructure("CBOR array too large")
                }
                items.reserveCapacity(Int(count))
                for _ in 0..<Int(count) { items.append(try readValue(depth: depth + 1)) }
            }
            return .array(items)
        case 5:
            let maxCollectionEntries = 4_096
            var entries: [(CBORValue, CBORValue)] = []
            var seenKeys = Set<CBORValue>()
            if info == 31 {
                while true {
                    guard offset < bytes.count else { throw CBORError.unexpectedEndOfData }
                    if bytes[offset] == 0xff { offset += 1; break }
                    guard entries.count < maxCollectionEntries else {
                        throw CBORError.invalidStructure("CBOR map too large")
                    }
                    let k = try readValue(depth: depth + 1)
                    let v = try readValue(depth: depth + 1)
                    guard seenKeys.insert(k).inserted else {
                        throw CBORError.invalidStructure("Duplicate CBOR map key")
                    }
                    entries.append((k, v))
                }
            } else {
                let count = try readArg(info)
                guard count <= UInt64(maxCollectionEntries) else {
                    throw CBORError.invalidStructure("CBOR map too large")
                }
                entries.reserveCapacity(Int(count))
                seenKeys.reserveCapacity(Int(count))
                for _ in 0..<Int(count) {
                    let k = try readValue(depth: depth + 1)
                    let v = try readValue(depth: depth + 1)
                    guard seenKeys.insert(k).inserted else {
                        throw CBORError.invalidStructure("Duplicate CBOR map key")
                    }
                    entries.append((k, v))
                }
            }
            return .map(entries)
        case 6:
            let tagStart = offset - 1
            let tagNum = try readArg(info)
            let inner = try readValue(depth: depth + 1)
            let rawTagBytes = Data(bytes[tagStart..<offset])
            return .tag(tagNum, CBORValue.Box(inner, rawEncodedTagBytes: rawTagBytes))
        case 7:
            switch info {
            case 20: return .bool(false)
            case 21: return .bool(true)
            case 22: return .null
            case 23: throw CBORError.invalidStructure("CBOR undefined simple value (23) is not supported")
            case 25:
                let data = try readBytes(2)
                let raw = UInt16(data[0]) << 8 | UInt16(data[1])
                return .double(Double(Float16(bitPattern: raw)))
            case 26:
                let data = try readBytes(4)
                let raw = UInt32(data[0]) << 24 | UInt32(data[1]) << 16 | UInt32(data[2]) << 8 | UInt32(data[3])
                return .double(Double(Float(bitPattern: raw)))
            case 27:
                let data = try readBytes(8)
                var raw: UInt64 = 0
                for b in data { raw = (raw << 8) | UInt64(b) }
                return .double(Double(bitPattern: raw))
            default:
                throw CBORError.unsupportedAdditionalInfo(info)
            }
        default:
            throw CBORError.invalidStructure("Invalid CBOR major type")
        }
    }
}

// MARK: - COSE_Sign1 & COSE_Key

nonisolated enum COSE {
    static let algES256: Int = -7
    static let headerAlg: Int = 1
    static let headerX5Chain: Int = 33

    nonisolated struct Sign1: Sendable {
        let protectedBytes: Data
        let protectedHeaders: CBORValue
        let unprotectedHeaders: CBORValue
        let payload: Data?
        let signature: Data
        let x5chain: [Data]
    }

    static func parseSign1(
        _ value: CBORValue,
        supportedCriticalHeaders: Set<Int64> = [Int64(headerAlg), Int64(headerX5Chain)]
    ) throws -> Sign1 {
        let unwrapped = value.unwrappedTag(18)
        guard let elements = unwrapped.arrayValue, elements.count == 4,
              let protectedBytes = elements[0].bytesValue,
              case .map = elements[1],
              let signature = elements[3].bytesValue, !signature.isEmpty
        else {
            throw CBORError.invalidStructure("Malformed COSE_Sign1")
        }
        let protectedHeaders: CBORValue = protectedBytes.isEmpty
            ? .map([])
            : try CBORDecoder.decode(protectedBytes)
        // RFC 9052 §3: header labels MUST NOT be duplicated across protected and unprotected buckets.
        guard let protectedEntries = protectedHeaders.mapEntries,
              let unprotectedEntries = elements[1].mapEntries
        else {
            throw CBORError.invalidStructure("COSE_Sign1 headers must be maps")
        }
        let protectedKeySet = Set(protectedEntries.map(\.0))
        if unprotectedEntries.contains(where: { protectedKeySet.contains($0.0) }) {
            throw CBORError.invalidStructure("Duplicate COSE header label across protected and unprotected headers")
        }
        // RFC 9052 §3.1: `crit` (label 2) MUST only appear in protected headers, every listed
        // label MUST be understood by this verification path, and MUST be present in protected headers.
        if elements[1][2] != nil {
            throw CBORError.invalidStructure("COSE crit header is forbidden in unprotected headers")
        }
        if let critValue = protectedHeaders[2] {
            guard let critItems = critValue.arrayValue, !critItems.isEmpty else {
                throw CBORError.invalidStructure("Malformed COSE crit header")
            }
            for item in critItems {
                guard let label = item.intValue,
                      supportedCriticalHeaders.contains(label),
                      let intLabel = Int(exactly: label),
                      protectedHeaders[intLabel] != nil
                else {
                    throw CBORError.invalidStructure("Unsupported or absent critical COSE header")
                }
            }
        }
        let payload: Data?
        switch elements[2] {
        case .bytes(let data): payload = data
        case .null: payload = nil
        default: throw CBORError.invalidStructure("COSE_Sign1 payload must be bstr or null")
        }

        let x5raw = protectedHeaders[headerX5Chain] ?? elements[1][headerX5Chain]
        var x5chain: [Data] = []
        if let single = x5raw?.bytesValue {
            x5chain = [single]
        } else if let list = x5raw?.arrayValue {
            for item in list {
                guard let cert = item.bytesValue else {
                    throw CBORError.invalidStructure("Malformed x5chain entry")
                }
                x5chain.append(cert)
            }
        }
        return Sign1(
            protectedBytes: protectedBytes,
            protectedHeaders: protectedHeaders,
            unprotectedHeaders: elements[1],
            payload: payload,
            signature: signature,
            x5chain: x5chain)
    }

    static func sigStructure(protectedBytes: Data, payload: Data, externalAAD: Data = Data()) -> Data {
        CBOREncoder.encode(.array([
            .text("Signature1"),
            .bytes(protectedBytes),
            .bytes(externalAAD),
            .bytes(payload),
        ]))
    }

    static func verifyES256(_ sign1: Sign1, key: P256.Signing.PublicKey, detachedPayload: Data? = nil) -> Bool {
        guard sign1.protectedHeaders[headerAlg]?.intValue == Int64(algES256),
              let signedPayload = sign1.payload ?? detachedPayload,
              sign1.signature.count == 64,
              let signature = try? P256.Signing.ECDSASignature(rawRepresentation: sign1.signature)
        else { return false }
        let tbs = sigStructure(protectedBytes: sign1.protectedBytes, payload: signedPayload)
        return key.isValidSignature(signature, for: tbs)
    }

    static func makeSign1(
        protectedHeaders: [(CBORValue, CBORValue)],
        unprotectedHeaders: [(CBORValue, CBORValue)] = [],
        payload: Data?,
        detachedPayload: Data? = nil,
        sign: (Data) throws -> Data
    ) throws -> CBORValue {
        let protectedBytes = protectedHeaders.isEmpty ? Data() : CBOREncoder.encode(.map(protectedHeaders))
        guard let signedPayload = payload ?? detachedPayload else {
            throw CBORError.invalidStructure("COSE_Sign1 requires payload or detachedPayload")
        }
        let tbs = sigStructure(protectedBytes: protectedBytes, payload: signedPayload)
        let signature = try sign(tbs)
        guard signature.count == 64 else {
            throw CBORError.invalidStructure("Expected 64-byte raw ES256 signature")
        }
        return .array([
            .bytes(protectedBytes),
            .map(unprotectedHeaders),
            payload.map { .bytes($0) } ?? .null,
            .bytes(signature),
        ])
    }

    /// Converts an EC2 P-256 `COSE_Key` map (`1: 2, -1: 1, -2: x, -3: y | bool`) to `PublicJWK`.
    /// Supports both uncompressed 32-byte Y coordinates and RFC 9053 §7.1.1 compressed Boolean Y parity.
    /// Rejects keys whose optional `alg` (3) or `key_ops` (4) parameters are incompatible with
    /// ES256 signature verification.
    static func publicJWK(from coseKey: CBORValue) -> PublicJWK? {
        guard coseKey[1]?.intValue == 2,
              coseKey[-1]?.intValue == 1,
              let x = coseKey[-2]?.bytesValue, x.count == 32
        else { return nil }
        if let alg = coseKey[3] {
            guard alg.intValue == Int64(COSE.algES256) else { return nil }
        }
        if let keyOpsRaw = coseKey[4] {
            guard let ops = keyOpsRaw.arrayValue, !ops.isEmpty,
                  ops.allSatisfy({ $0.intValue != nil || $0.textValue != nil }),
                  ops.contains(where: { $0.intValue == 2 })
            else { return nil }
        }
        if let y = coseKey[-3]?.bytesValue, y.count == 32 {
            return PublicJWK(x: x, y: y)
        }
        if case .bool(let yParity) = coseKey[-3] {
            var compressed = Data(capacity: 33)
            compressed.append(yParity ? 0x03 : 0x02)
            compressed.append(x)
            guard let key = try? P256.Signing.PublicKey(compressedRepresentation: compressed) else {
                return nil
            }
            return PublicJWK(x963: key.x963Representation)
        }
        return nil
    }
}
