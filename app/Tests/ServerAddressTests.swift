import XCTest
@testable import Viewer

/// What a person types or scans to reach a server.
final class ServerAddressTests: XCTestCase {
    private func address(_ typed: String) -> ServerAddress? {
        if case let .success(a) = ServerAddress.parse(typed) { return a }
        return nil
    }

    private func refused(_ typed: String) -> String? {
        if case let .failure(e) = ServerAddress.parse(typed) { return e.words }
        return nil
    }

    func testANameAloneTakes443() {
        XCTAssertEqual(address("example.org"), ServerAddress(host: "example.org", port: 443))
        XCTAssertEqual(address("  Example-Server  "), ServerAddress(host: "Example-Server", port: 443))
    }

    func testATypedPortIsUsed() {
        XCTAssertEqual(address("example.org:8443"), ServerAddress(host: "example.org", port: 8443))
        XCTAssertEqual(address("https://example.org:8443/"), ServerAddress(host: "example.org", port: 8443))
        XCTAssertEqual(address("192.0.2.10:8443"), ServerAddress(host: "192.0.2.10", port: 8443))
    }

    func testIpv6Addresses() {
        XCTAssertEqual(address("::1"), ServerAddress(host: "::1", port: 443))
        XCTAssertEqual(address("[2001:db8::10]:8443"), ServerAddress(host: "2001:db8::10", port: 8443))
        XCTAssertEqual(address("[2001:db8::10]:8443")?.origin, "https://[2001:db8::10]:8443")
        XCTAssertEqual(address("[::1]")?.shown, "[::1]")
    }

    func testWhatCantBeUsedIsSaidInWords() {
        XCTAssertNotNil(refused("http://example.org")?.range(of: "only over https"))
        XCTAssertNotNil(refused("")?.range(of: "Type the server's name"))
        XCTAssertNotNil(refused("example.org:port")?.range(of: "isn't a number"))
        XCTAssertNotNil(refused("example.org:70000")?.range(of: "outside 1 to 65535"))
        XCTAssertNotNil(refused("exa mple.org")?.range(of: "isn't a server's name"))
        XCTAssertNotNil(refused("[2001:db8::10")?.range(of: "isn't a server's name"))
    }

    func testAnInternationalNameIsAskedForInItsPlainForm() throws {
        guard case let .failure(e) = ServerAddress.parse("ex\u{E4}mple.org") else { return XCTFail("taken") }
        XCTAssertNotNil(e.words.range(of: "plain letters and digits"))
        XCTAssertNotNil(e.fix?.range(of: "xn--"))
        XCTAssertEqual(address("xn--exmple-cua.org"), ServerAddress(host: "xn--exmple-cua.org", port: 443))
    }

    func testAnAddressWithAZoneIsRefusedWithTheWayToTheName() throws {
        for typed in ["fe80::1%en0", "[fe80::1%en0]:8443", "[fe80::1%25en0]:8443"] {
            guard case let .failure(e) = ServerAddress.parse(typed) else { return XCTFail("\(typed) was taken") }
            XCTAssertNotNil(e.words.range(of: "one network link only"), typed)
            XCTAssertNotNil(e.fix?.range(of: "server's name"), typed)
        }
    }

    func testAShownAddressIsReadBackAsTheSame() {
        for a in [ServerAddress(host: "server.local", port: 8443), ServerAddress(host: "example.org", port: 443),
                  ServerAddress(host: "192.0.2.10", port: 8443), ServerAddress(host: "2001:db8::10", port: 8443),
                  ServerAddress(host: "2001:db8::10", port: 443)] {
            XCTAssertEqual(address(a.shown), a, a.shown)
        }
    }

    func testAShownAddressLeavesOut443() {
        XCTAssertEqual(ServerAddress(host: "example.org", port: 443).shown, "example.org")
        XCTAssertEqual(ServerAddress(host: "example.org", port: 8443).shown, "example.org:8443")
        XCTAssertEqual(ServerAddress(host: "example.org", port: 8443).url("/a?b=c")?.absoluteString,
                       "https://example.org:8443/a?b=c")
    }

    func testAScannedCodeIsTheNameAndSixDigits() {
        let found = ServerAddress.parseCode("example.org:8443 482913")
        XCTAssertEqual(found?.0, ServerAddress(host: "example.org", port: 8443))
        XCTAssertEqual(found?.1, "482913")
        XCTAssertEqual(ServerAddress.parseCode("example.org 482913")?.0.port, 443)
        XCTAssertNil(ServerAddress.parseCode("example.org"))
        XCTAssertNil(ServerAddress.parseCode("example.org 48291"))
        XCTAssertNil(ServerAddress.parseCode("https://example.org/#key=abc"))
    }

    func testACodeMayBeTypedWithSpacesOrDashes() {
        XCTAssertEqual(PairingCode.digits("482 913"), "482913")
        XCTAssertEqual(PairingCode.digits("482-913"), "482913")
        XCTAssertNil(PairingCode.digits("48291"))
        XCTAssertNil(PairingCode.digits("48291x"))
        XCTAssertNil(PairingCode.digits("٤٨٢٩١٣"))
    }
}
