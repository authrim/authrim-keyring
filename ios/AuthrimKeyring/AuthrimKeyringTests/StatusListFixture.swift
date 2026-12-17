import Compression
import CryptoKit
import Foundation
@testable import AuthrimKeyring

/// Token Status Lists as the Authrim server writes them, signed like its HAIP tokens (the test
/// issuing CA's leaf key and an `x5c` chain without the root).
enum StatusListFixture {
    static let host = "issuer.example.com"
    static let issuer = URL(string: "https://issuer.example.com")!
    static let listURI = "https://issuer.example.com/vci/status-lists/list-1"
    static let vct = AuthrimCATrustSource.identityVCT
    static let root = Data(base64Encoded: AuthrimPKIFixture.root)!
    static var leafKey: P256.Signing.PrivateKey {
        try! P256.Signing.PrivateKey(rawRepresentation: Data(base64Encoded: AuthrimPKIFixture.leafScalar)!)
    }
    static let chain = [AuthrimPKIFixture.leaf, AuthrimPKIFixture.issuingCA]
    static var trust: AuthrimCATrustSource { AuthrimCATrustSource(roots: [root]) }

    /// zlib (RFC 1950) around the raw deflate the Compression framework writes.
    static func zlib(_ bytes: [UInt8]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: bytes.count + 4096)
        let size = compression_encode_buffer(&out, out.count, bytes, bytes.count, nil, COMPRESSION_ZLIB)
        var a: UInt32 = 1, b: UInt32 = 0
        for byte in bytes { a = (a + UInt32(byte)) % 65_521; b = (b + a) % 65_521 }
        let adler = b << 16 | a
        return [0x78, 0x9C] + out[0..<size] + [UInt8(adler >> 24), UInt8(adler >> 16 & 0xFF), UInt8(adler >> 8 & 0xFF), UInt8(adler & 0xFF)]
    }

    /// The packed list: `entries` maps index to value, least significant bits first.
    static func packed(_ entries: [Int: Int], bits: Int, capacity: Int = 4096) -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: capacity * bits / 8)
        for (index, value) in entries {
            let perByte = 8 / bits
            bytes[index / perByte] |= UInt8(value << ((index % perByte) * bits))
        }
        return bytes
    }

    static func lst(_ entries: [Int: Int], bits: Int = 2) -> String {
        Base64URL.encode(Data(zlib(packed(entries, bits: bits))))
    }

    struct Options {
        var sub = StatusListFixture.listURI
        var iss = StatusListFixture.issuer.absoluteString
        var typ = "statuslist+jwt"
        var iat: Date
        var exp: Date
        var ttl: Int? = 300
        var bits = 2
        var lst: String
        var signer: P256.Signing.PrivateKey = StatusListFixture.leafKey
        var x5c: [String]? = StatusListFixture.chain
        var kid: String?
        var nbf: Date?
        init(now: Date, entries: [Int: Int]) {
            iat = now.addingTimeInterval(-60)
            exp = now.addingTimeInterval(86_400)
            lst = StatusListFixture.lst(entries)
        }
    }

    static func token(_ o: Options) throws -> String {
        var header: [String: Any] = ["alg": "ES256", "typ": o.typ]
        if let x5c = o.x5c { header["x5c"] = x5c }
        if let kid = o.kid { header["kid"] = kid }
        var payload: [String: Any] = [
            "iss": o.iss, "sub": o.sub, "iat": Int(o.iat.timeIntervalSince1970), "exp": Int(o.exp.timeIntervalSince1970),
            "status_list": ["bits": o.bits, "lst": o.lst],
        ]
        if let ttl = o.ttl { payload["ttl"] = ttl }
        if let nbf = o.nbf { payload["nbf"] = Int(nbf.timeIntervalSince1970) }
        return try JWS.make(header: header, payload: payload) { try o.signer.signature(for: $0).rawRepresentation }
    }

    /// A stored credential whose issuer JWT carries `status.status_list`.
    static func credential(
        index: Int, uri: String = listURI, vct: String = vct, status: Any? = nil, issuer: URL = issuer,
        statusCheck: CredentialStatusRecord? = nil, issuedAt: Date = Date(), keyTag: String = UUID().uuidString,
        signedIssuer: String? = nil
    ) throws -> StoredCredential {
        let holder = TestSigner(tag: keyTag, key: P256.Signing.PrivateKey())
        var options = TestIssuer.Options()
        options.vct = vct
        options.iss = signedIssuer ?? issuer.absoluteString
        options.extraPayload = ["status": status ?? ["status_list": ["idx": index, "uri": uri]]]
        let sd = try TestIssuer().sdJwt(holder: holder.publicJWK, options)
        var stored = StoredCredential(
            id: UUID(), issuer: issuer, issuerDisplayName: nil, credentialConfigurationId: "x", vct: vct,
            credentialName: "Credential", claims: [:], issuedAt: issuedAt, expiresAt: Date().addingTimeInterval(3_600),
            keyTag: keyTag, confirmationCode: "ABCD-EFGH", sdJwt: sd)
        stored.statusCheck = statusCheck
        return stored
    }

    static func serve(_ token: String, uri: String = listURI) {
        StubURLProtocol.on("GET", uri) { _ in
            .init(headers: ["Content-Type": "application/statuslist+jwt", "Cache-Control": "public, max-age=300"],
                  body: Data(token.utf8))
        }
    }
}
