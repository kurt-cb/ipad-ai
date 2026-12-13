import Foundation

/// Where a server is: its name or address as typed, and its TLS port.
///
/// A person types the server's name, or `name:port`, and its code beside it; a QR holds both as
/// `<name>[:port] <6 digits>`. A name with no port takes 443, unless a Bonjour advertisement names
/// it (see Finder). An IPv6 address with a zone is never used: a server found at one is reached by
/// its host name.
///
/// References: docs/DESIGN.md, section 1
struct ServerAddress: Codable, Equatable, Hashable {
    static let defaultPort = 443

    var host: String
    var port: Int

    /// The host as a URL writes it: an IPv6 literal in brackets.
    var hostForURL: String {
        host.contains(":") ? "[\(host)]" : host
    }

    /// What a person reads: `name`, or `name:port` when the port isn't 443.
    var shown: String {
        port == ServerAddress.defaultPort ? hostForURL : "\(hostForURL):\(port)"
    }

    var origin: String {
        port == ServerAddress.defaultPort ? "https://\(hostForURL)" : "https://\(hostForURL):\(port)"
    }

    func url(_ path: String) -> URL? {
        URL(string: origin + path)
    }

    /// A typed name or address, with its port when it has one; or why it can't be used.
    static func parse(_ typed: String) -> Result<ServerAddress, ViewerError> {
        var text = typed.trimmingCharacters(in: .whitespacesAndNewlines)
        if text.lowercased().hasPrefix("http://") {
            return .failure(.words("The app talks to a server only over https. Type the server's name alone.",
                                   fix: nil))
        }
        if text.lowercased().hasPrefix("https://") {
            text = String(text.dropFirst("https://".count))
        }
        while text.hasSuffix("/") {
            text.removeLast()
        }
        if text.isEmpty {
            return .failure(.words("Type the server's name, as its screen shows it.", fix: nil))
        }
        var host = text
        var port: Int?
        if text.hasPrefix("[") {
            guard let close = text.firstIndex(of: "]") else {
                return .failure(.words("\(typed) isn't a server's name or address.", fix: nil))
            }
            host = String(text[text.index(after: text.startIndex)..<close])
            let rest = text[text.index(after: close)...]
            if rest.hasPrefix(":") {
                port = Int(rest.dropFirst())
                if port == nil {
                    return .failure(.words("\(typed) has a port that isn't a number.", fix: nil))
                }
            } else if !rest.isEmpty {
                return .failure(.words("\(typed) isn't a server's name or address.", fix: nil))
            }
        } else if text.filter({ $0 == ":" }).count == 1 {
            let parts = text.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
            host = String(parts[0])
            port = Int(parts[1])
            if port == nil {
                return .failure(.words("\(typed) has a port that isn't a number.", fix: nil))
            }
        }
        if let p = port, !(1...65535).contains(p) {
            return .failure(.words("\(typed) has a port outside 1 to 65535.", fix: nil))
        }
        if host.unicodeScalars.contains(where: { !$0.isASCII }) {
            return .failure(.words("Type the server's name in plain letters and digits: \(typed) has others.",
                                   fix: "An international name is typed in its xn-- form."))
        }
        if host.contains("%") {
            return .failure(.words("\(typed) is an address on one network link only, which the app doesn't pair with.",
                                   fix: "Type the server's name, or pick it from the servers found on this network."))
        }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:")
        if host.isEmpty || host.unicodeScalars.contains(where: { !allowed.contains($0) }) {
            return .failure(.words("\(typed) isn't a server's name or address.", fix: nil))
        }
        return .success(ServerAddress(host: host, port: port ?? defaultPort))
    }

    /// A QR's text, `<name>[:port] <6 digits>`: the address and the code; or nil when it isn't one.
    static func parseCode(_ scanned: String) -> (ServerAddress, String)? {
        let parts = scanned.split(whereSeparator: { $0 == " " || $0 == "\n" })
        guard parts.count == 2, let code = PairingCode.digits(String(parts[1])),
              case let .success(address) = parse(String(parts[0])) else { return nil }
        return (address, code)
    }
}

/// The six digits a server shows for pairing, which may be typed with spaces or dashes.
enum PairingCode {
    static func digits(_ typed: String) -> String? {
        let kept = typed.filter { $0 != " " && $0 != "-" }
        guard kept.count == 6, kept.allSatisfy({ $0.isASCII && $0.isNumber }) else { return nil }
        return kept
    }
}
