import Foundation
import Network
import dnssd

/// The servers that advertise the viewer contract on this network, by Bonjour (`_viewer._tcp`),
/// each with the host name and port its advertisement names, and the hint of its key. A name typed
/// with no port takes the host name and port of the server found by that name.
///
/// A found server is paired by its host name, such as `server.local`, never by an address the name
/// resolves to: that may be an IPv6 address of one network link alone, which a URL can't carry.
///
/// References: docs/DESIGN.md, section 1
@MainActor
final class Finder: ObservableObject {
    struct Found: Identifiable, Equatable {
        var id: String { name }
        let name: String
        var address: ServerAddress?
        let keyHint: String?
        /// Why the app can't pair with it, when its advertisement names a host it can't use.
        var unusable: String? = nil
    }

    static let type = "_viewer._tcp"
    /// What the network says when the person hasn't let the app reach the local network.
    static let policyDenied: Int32 = -65570

    @Published private(set) var found: [Found] = []
    @Published private(set) var localNetworkRefused = false

    private var browser: NWBrowser?
    private var resolving: [String: Resolver] = [:]

    func start() {
        guard browser == nil else { return }
        let browser = NWBrowser(for: .bonjourWithTXTRecord(type: Finder.type, domain: nil), using: .tcp)
        browser.stateUpdateHandler = { [weak self] state in
            Task { @MainActor in
                switch state {
                case let .waiting(error), let .failed(error):
                    self?.localNetworkRefused = Finder.isPolicyDenied(error)
                case .ready:
                    self?.localNetworkRefused = false
                default:
                    break
                }
            }
        }
        browser.browseResultsChangedHandler = { [weak self] results, _ in
            Task { @MainActor in self?.update(results) }
        }
        browser.start(queue: .main)
        self.browser = browser
    }

    /// Stop looking. What was found is let go too, so the next look finds and resolves afresh.
    func stop() {
        browser?.cancel()
        browser = nil
        for resolver in resolving.values {
            resolver.cancel()
        }
        resolving = [:]
        found = []
    }

    /// The host name and port that Bonjour gives for a name typed with no port: the server
    /// advertised under that name, or at that host.
    func address(for typed: String) -> ServerAddress? {
        Finder.match(typed, in: found)
    }

    static func match(_ typed: String, in found: [Found]) -> ServerAddress? {
        let name = typed.trimmingCharacters(in: .whitespaces).lowercased()
        return found.first { $0.name.lowercased() == name || $0.address?.host.lowercased() == name }?.address
    }

    static func isPolicyDenied(_ error: NWError) -> Bool {
        if case let .dns(code) = error { return code == policyDenied }
        return false
    }

    private func update(_ results: Set<NWBrowser.Result>) {
        var next: [Found] = []
        for result in results {
            guard case let .service(name, type, domain, interface) = result.endpoint else { continue }
            var hint: String?
            if case let .bonjour(txt) = result.metadata {
                hint = txt["key"]
            }
            let known = found.first { $0.name == name }
            next.append(Found(name: name, address: known?.address, keyHint: hint, unusable: known?.unusable))
            if known?.address == nil && known?.unusable == nil {
                resolve(name: name, type: type, domain: domain, interface: interface)
            }
        }
        found = next.sorted { $0.name < $1.name }
    }

    /// The host name and port an advertisement names, by a DNS-SD resolve, which stops once
    /// answered. A resolve that fails is let go, and the next change Bonjour reports tries again. A
    /// host the app can't pair by isn't tried again: the list says why, since the server would only
    /// name it again.
    private func resolve(name: String, type: String, domain: String, interface: NWInterface?) {
        guard resolving[name] == nil else { return }
        resolving[name] = Resolver(name: name, type: type, domain: domain,
                                   interface: UInt32(interface?.index ?? 0)) { [weak self] answer in
            guard let self else { return }
            self.resolving[name]?.cancel()
            self.resolving[name] = nil
            guard case let .found(target, port) = answer,
                  let i = self.found.firstIndex(where: { $0.name == name }) else { return }
            if let address = Finder.address(target: target, port: port) {
                self.found[i].address = address
            } else {
                self.found[i].unusable = Finder.unusable(target: target, port: port)
            }
        }
    }

    /// Why the host and port an advertisement names can't be paired by.
    static func unusable(target: String, port: Int) -> String {
        guard (1...65535).contains(port) else {
            return "It names port \(port), which no server listens on. Type the server's name and port instead."
        }
        var host = target
        while host.hasSuffix(".") {
            host.removeLast()
        }
        return "It names its host as \(host), which the app can't pair by. Type the server's name or address instead."
    }

    /// The address a found server is paired by: the host name its advertisement names, without the
    /// final dot, and its port. A target that's an address is used only when it's IPv4 or a global
    /// IPv6 address with no zone.
    static func address(target: String, port: Int) -> ServerAddress? {
        var host = target
        while host.hasSuffix(".") {
            host.removeLast()
        }
        guard (1...65535).contains(port), case let .success(parsed) = ServerAddress.parse(host) else { return nil }
        if let v6 = IPv6Address(parsed.host) {
            let uniqueLocal = (v6.rawValue.first ?? 0) & 0xFE == 0xFC
            if v6.isLinkLocal || v6.isLoopback || v6.isMulticast || uniqueLocal || v6.interface != nil {
                return nil
            }
        }
        return ServerAddress(host: parsed.host, port: port)
    }
}

/// One DNS-SD resolve of a Bonjour advertisement, answered once on the main queue: the host name and
/// port it names, or that it failed. It stops when cancelled or let go.
final class Resolver {
    enum Answer: Equatable {
        case found(String, Int)
        case failed
    }

    private var ref: DNSServiceRef?
    private let answer: (Answer) -> Void

    init(name: String, type: String, domain: String, interface: UInt32, answer: @escaping (Answer) -> Void) {
        self.answer = answer
        let context = Unmanaged.passUnretained(self).toOpaque()
        let status = DNSServiceResolve(&ref, 0, interface, name, type, domain, { _, _, _, error, _, target, port, _, _, context in
            guard let context else { return }
            let resolver = Unmanaged<Resolver>.fromOpaque(context).takeUnretainedValue()
            if error == DNSServiceErrorType(kDNSServiceErr_NoError), let target {
                resolver.answer(.found(String(cString: target), Int(UInt16(bigEndian: port))))
            } else {
                resolver.answer(.failed)
            }
        }, context)
        if status == DNSServiceErrorType(kDNSServiceErr_NoError), let ref {
            DNSServiceSetDispatchQueue(ref, .main)
        } else {
            ref = nil
            DispatchQueue.main.async { answer(.failed) }
        }
    }

    func cancel() {
        if let ref {
            DNSServiceRefDeallocate(ref)
        }
        ref = nil
    }

    deinit {
        cancel()
    }
}
