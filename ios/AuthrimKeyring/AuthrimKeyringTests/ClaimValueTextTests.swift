import Foundation
import Testing
@testable import AuthrimKeyring

@Suite
struct ClaimValueTextTests {
    @Test func objectsAndListsBecomeReadableLines() {
        #expect(ClaimValueText.readable(#"["JP"]"#) == "JP")
        #expect(ClaimValueText.readable(#"["JP","LU"]"#) == "JP, LU")
        #expect(ClaimValueText.readable(#"{"postal_code":"1400013"}"#) == "Postal code: 1400013")
        #expect(ClaimValueText.readable(#"{"country":"Japan","locality":"Nakano-ku","region":"Tokyo"}"#)
            == "Country: Japan\nLocality: Nakano-ku\nRegion: Tokyo")
        #expect(ClaimValueText.readable(#"{"address":{"streetAddress":"1 Main","tags":["a","b"]},"over18":true,"n":3}"#)
            == "Address:\n  Street address: 1 Main\n  Tags: a, b\nN: 3\nOver18: true")
        #expect(ClaimValueText.readable(#"[{"code":"A"},{"code":"B"}]"#) == "  Code: A\n\n  Code: B")
    }

    @Test func anythingElseIsShownAsTheIssuerWroteIt() {
        for value in ["Hoshina", "1981-12-15", "", "{not json", "[1,", "{}", "[]", "12", "true"] {
            #expect(ClaimValueText.readable(value) == value)
        }
        // Too deep to lay out: left alone rather than cut.
        let deep = #"{"a":{"b":{"c":{"d":{"e":"x"}}}}}"#
        #expect(ClaimValueText.readable(deep) == deep)
        let long = "[\"" + String(repeating: "x", count: ClaimValueText.maxLength) + "\"]"
        #expect(ClaimValueText.readable(long) == long)
    }
}
