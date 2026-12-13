import XCTest
@testable import Viewer

/// A page goes only to its paired server; the content rules block every other server's loads.
@MainActor
final class OriginTests: XCTestCase {
    private let server = ServerAddress(host: "example.org", port: 8443)

    func testOnlyAnotherServerIsRefused() {
        XCTAssertTrue(Origin.allows(URL(string: "https://example.org:8443/files/"), server))
        XCTAssertTrue(Origin.allows(URL(string: "https://EXAMPLE.org:8443/"), server))
        XCTAssertTrue(Origin.allows(URL(string: "wss://example.org:8443/live"), server))
        XCTAssertTrue(Origin.allows(URL(string: "about:blank"), server))
        XCTAssertTrue(Origin.allows(URL(string: "blob:https://example.org:8443/0a1b"), server))
        XCTAssertTrue(Origin.allows(URL(string: "data:text/plain,hello"), server))
        XCTAssertFalse(Origin.allows(URL(string: "https://example.org/"), server))
        XCTAssertFalse(Origin.allows(URL(string: "http://example.org:8443/"), server))
        XCTAssertFalse(Origin.allows(URL(string: "wss://example.net:8443/"), server))
        XCTAssertFalse(Origin.allows(URL(string: "https://example.net:8443/"), server))
        XCTAssertFalse(Origin.allows(URL(string: "https://example.org.example.net:8443/"), server))
        XCTAssertTrue(Origin.allows(URL(string: "https://example.org/"), ServerAddress(host: "example.org", port: 443)))
        XCTAssertTrue(Origin.allows(URL(string: "https://[::1]:8443/"), ServerAddress(host: "::1", port: 8443)))
    }

    private func filters(_ address: ServerAddress) throws -> [NSRegularExpression] {
        let rules = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(Origin.rules(address).utf8)) as? [[String: Any]])
        XCTAssertEqual((rules.first?["action"] as? [String: String])?["type"], "block")
        return try rules.dropFirst().map { rule in
            XCTAssertEqual((rule["action"] as? [String: String])?["type"], "ignore-previous-rules")
            return try NSRegularExpression(pattern: XCTUnwrap((rule["trigger"] as? [String: String])?["url-filter"]))
        }
    }

    private func passes(_ url: String, _ filters: [NSRegularExpression]) -> Bool {
        filters.contains { $0.firstMatch(in: url, range: NSRange(url.startIndex..., in: url)) != nil }
    }

    func testTheContentRulesPassTheServersOwnLoadsAndBlockEveryOther() throws {
        let rules = try filters(server)
        XCTAssertTrue(passes("https://example.org:8443/files/a.png", rules))
        XCTAssertTrue(passes("wss://example.org:8443/live", rules))
        XCTAssertTrue(passes("blob:https://example.org:8443/0a1b", rules))
        XCTAssertTrue(passes("data:image/png;base64,AAAA", rules))
        XCTAssertFalse(passes("https://example.org.example.net:8443/a.png", rules))
        XCTAssertFalse(passes("https://example.net/a.png", rules))
        XCTAssertFalse(passes("https://example.org:9443/a.png", rules))
        let standard = try filters(ServerAddress(host: "example.org", port: 443))
        XCTAssertTrue(passes("https://example.org/a.png", standard), "a URL leaves out 443")
    }

    func testWebKitCompilesTheContentRules() async throws {
        for address in [server, ServerAddress(host: "example.org", port: 443), ServerAddress(host: "::1", port: 8443)] {
            let result = await Origin.compile(address, identifier: "viewer-test-\(UUID().uuidString)")
            if case let .failure(e) = result {
                XCTFail("\(address.shown): \(e.words)")
            }
        }
    }
}
