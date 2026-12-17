import Compression
import Foundation

/// The compressed bit array of a Token Status List and the reading of one entry.
///
/// What the Authrim server writes (`status-list-codec.ts`, format `ietf_tsl_v1`): `lst` is base64url
/// of a zlib stream (RFC 1950, the `deflate` of the Compression Streams API), not gzip. `bits` is 1, 2,
/// 4 or 8 bits per entry, and entry `i` sits in byte `i / (8 / bits)` at bit offset
/// `(i % (8 / bits)) * bits`, counted from the least significant bit.
nonisolated enum StatusListDecoder {
    /// The server writes up to 16 MiB (2^27 one-bit entries); a phone reads a quarter of that.
    static let maxDecodedBytes = 4 * 1024 * 1024
    static let maxCompressedBytes = 1024 * 1024
    static let validBits: Set<Int> = [1, 2, 4, 8]

    struct Failure: Error, Equatable { let reason: String }

    /// The decompressed bytes of `lst`.
    static func bytes(fromEncoded lst: String, maxDecoded: Int = maxDecodedBytes) throws -> [UInt8] {
        guard let compressed = Base64URL.decode(lst) else { throw Failure(reason: "lst is not base64url") }
        guard compressed.count >= 6, compressed.count <= maxCompressedBytes else {
            throw Failure(reason: "lst has an unsupported size")
        }
        let input = [UInt8](compressed)
        // CM = 8 (deflate), no preset dictionary, and (CMF * 256 + FLG) divisible by 31.
        guard input[0] & 0x0F == 8, (Int(input[0]) << 8 | Int(input[1])) % 31 == 0, input[1] & 0x20 == 0 else {
            throw Failure(reason: "lst is not a zlib stream")
        }
        let body = Array(input[2..<(input.count - 4)])
        let expectedAdler = input.suffix(4).reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        // One byte more than allowed: a full buffer means the list is too large, not that it fits exactly.
        var output = [UInt8](repeating: 0, count: maxDecoded + 1)
        let written = body.withUnsafeBufferPointer { source in
            output.withUnsafeMutableBufferPointer { target in
                compression_decode_buffer(
                    target.baseAddress!, target.count, source.baseAddress!, source.count, nil, COMPRESSION_ZLIB)
            }
        }
        guard written > 0 else { throw Failure(reason: "lst cannot be decompressed") }
        guard written <= maxDecoded else { throw Failure(reason: "the decompressed list is too large") }
        output.removeSubrange(written...)
        // A truncated or damaged stream fails the checksum the zlib trailer carries.
        guard adler32(output) == expectedAdler else { throw Failure(reason: "the list checksum does not match") }
        return output
    }

    /// The value of entry `index`. Throws when `bits` is not allowed or the entry is past the list.
    static func entry(in bytes: [UInt8], index: Int, bits: Int) throws -> Int {
        guard validBits.contains(bits) else { throw Failure(reason: "bits must be 1, 2, 4 or 8") }
        guard index >= 0 else { throw Failure(reason: "idx is negative") }
        let perByte = 8 / bits
        let byteIndex = index / perByte
        guard byteIndex < bytes.count else { throw Failure(reason: "idx is past the end of the list") }
        let shift = (index % perByte) * bits
        return Int(bytes[byteIndex] >> UInt8(shift)) & ((1 << bits) - 1)
    }

    /// 0 valid, 1 revoked, 2 suspended; any other value is not one this wallet acts on.
    static func value(of entry: Int) -> CredentialStatusValue? {
        switch entry {
        case 0: .valid
        case 1: .revoked
        case 2: .suspended
        default: nil
        }
    }

    private static func adler32(_ bytes: [UInt8]) -> UInt32 {
        var a: UInt32 = 1
        var b: UInt32 = 0
        for byte in bytes {
            a = (a + UInt32(byte)) % 65_521
            b = (b + a) % 65_521
        }
        return b << 16 | a
    }
}
