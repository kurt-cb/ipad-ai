import Network
import XCTest
@testable import Viewer

/// A found server is paired by the host name its advertisement names, and a name typed with no port
/// takes that host name and port.
@MainActor
final class FinderTests: XCTestCase {
    private let found = [
        Finder.Found(name: "Example Server", address: ServerAddress(host: "server.example.org", port: 8443), keyHint: "0123456789abcdef"),
        Finder.Found(name: "Example Desk", address: nil, keyHint: nil),
    ]

    func testATypedNameTakesTheFoundServersAddressAndPort() {
        let server = ServerAddress(host: "server.example.org", port: 8443)
        XCTAssertEqual(Finder.match("Example Server", in: found), server)
        XCTAssertEqual(Finder.match("server.example.org", in: found), server)
        XCTAssertEqual(Finder.match("SERVER.example.org ", in: found), server)
    }

    func testANameNotFoundOrNotResolvedHasNoPort() {
        XCTAssertNil(Finder.match("other.example.org", in: found))
        XCTAssertNil(Finder.match("Example Desk", in: found))
    }

    func testAFoundServerIsPairedByItsHostNameWithoutTheFinalDot() {
        XCTAssertEqual(Finder.address(target: "server.local.", port: 8443), ServerAddress(host: "server.local", port: 8443))
        XCTAssertEqual(Finder.address(target: "server.local", port: 443)?.shown, "server.local")
        XCTAssertNil(Finder.address(target: "server.local.", port: 0))
    }

    func testAFoundServerWithOnlyALinkLocalAddressIsPairedByName() throws {
        // The advertisement names the host; whatever addresses that name has, the pairing keeps the name,
        // which reaches the server across a new address or another link.
        let byName = try XCTUnwrap(Finder.address(target: "server.local.", port: 8443))
        XCTAssertEqual(byName.host, "server.local")
        XCTAssertEqual(ServerAddress.parse(byName.shown), .success(byName))
        // A target that's itself a link-local, zoned, loopback or unique-local address is never used.
        for target in ["fe80::1%en0", "fe80::1", "::1", "fd12:3456::1", "ff02::fb"] {
            XCTAssertNil(Finder.address(target: target, port: 8443), target)
        }
    }

    func testATargetThatsIPv4OrAGlobalIPv6AddressIsUsed() {
        XCTAssertEqual(Finder.address(target: "192.0.2.10", port: 8443), ServerAddress(host: "192.0.2.10", port: 8443))
        XCTAssertEqual(Finder.address(target: "2001:db8::10", port: 8443), ServerAddress(host: "2001:db8::10", port: 8443))
    }

    func testAHostThatCantBePairedBySaysWhy() {
        XCTAssertEqual(Finder.unusable(target: "fe80::1%en0.", port: 8443),
                       "It names its host as fe80::1%en0, which the app can't pair by. Type the server's name or address instead.")
        XCTAssertNotNil(Finder.unusable(target: "server.local.", port: 0).range(of: "It names port 0"))
    }

    func testAResolveThatCantStartAnswersFailed() async throws {
        var answers: [Resolver.Answer] = []
        let resolver = Resolver(name: "Example", type: "not a service type", domain: "local.", interface: 0) {
            answers.append($0)
        }
        let end = Date().addingTimeInterval(10)
        while answers.isEmpty && Date() < end {
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        XCTAssertEqual(answers, [.failed])
        resolver.cancel()
    }

    func testALocalNetworkRefusalIsKnown() {
        XCTAssertTrue(Finder.isPolicyDenied(.dns(Finder.policyDenied)))
        XCTAssertFalse(Finder.isPolicyDenied(.dns(-65537)))
        XCTAssertFalse(Finder.isPolicyDenied(.posix(.ECONNREFUSED)))
    }
}
