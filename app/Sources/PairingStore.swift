import Foundation
import Security

/// Where a pairing's token is kept: the Keychain in the app, memory in a test.
protocol SecretStore {
    func set(_ value: String, for key: String) throws
    func get(_ key: String) -> String?
    func remove(_ key: String)
}

/// The Keychain, for this device only, readable once it's been unlocked after a start.
struct KeychainStore: SecretStore {
    var service = "viewer.tokens"

    private func query(_ key: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: key]
    }

    /// Keep a value: the one kept before is changed in place, so a failure leaves it as it was.
    func set(_ value: String, for key: String) throws {
        let data = Data(value.utf8)
        var status = SecItemUpdate(query(key) as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecItemNotFound {
            var add = query(key)
            add[kSecValueData as String] = data
            add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            status = SecItemAdd(add as CFDictionary, nil)
        }
        guard status == errSecSuccess else {
            throw ViewerError.words("The pairing couldn't be kept in this iPad's Keychain (\(status)).", fix: nil)
        }
    }

    func get(_ key: String) -> String? {
        var q = query(key)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var found: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &found) == errSecSuccess, let data = found as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    func remove(_ key: String) {
        SecItemDelete(query(key) as CFDictionary)
    }
}

final class MemoryStore: SecretStore {
    private var values: [String: String] = [:]

    func set(_ value: String, for key: String) throws {
        values[key] = value
    }

    func get(_ key: String) -> String? {
        values[key]
    }

    func remove(_ key: String) {
        values[key] = nil
    }
}

/// One pairing: the server, its key, this device's record there, and the profile it gave.
/// The token isn't here: it's kept in a SecretStore, under the pairing's id.
struct Pairing: Codable, Identifiable, Equatable {
    var id: UUID
    var address: ServerAddress
    var pin: String
    var deviceId: String
    var deviceName: String
    var profileJSON: Data
    /// The web data store of this pairing's pages: its cookies and web storage, and no other's.
    var storeId: UUID
    var pairedAt: Date

    var profile: Profile? {
        try? Profile.decode(profileJSON)
    }

    var name: String {
        profile?.name ?? address.shown
    }
}

/// The pairings this app holds, the one shown now, and their tokens.
///
/// References: docs/DESIGN.md, section 1, "Several pairings"
final class PairingStore: ObservableObject {
    @Published private(set) var pairings: [Pairing] = []
    @Published var current: UUID?

    private let defaults: UserDefaults
    private let secrets: SecretStore
    private let key = "viewer.pairings"

    init(defaults: UserDefaults = .standard, secrets: SecretStore = KeychainStore()) {
        self.defaults = defaults
        self.secrets = secrets
        if let data = defaults.data(forKey: key),
           let kept = try? JSONDecoder().decode([Pairing].self, from: data) {
            pairings = kept
        }
        if pairings.count == 1 {
            current = pairings[0].id
        }
    }

    func token(for id: UUID) -> String? {
        secrets.get(id.uuidString)
    }

    func pairing(_ id: UUID?) -> Pairing? {
        pairings.first { $0.id == id }
    }

    /// What keeping a pairing did: the pairing as kept, and the ones it took the place of.
    struct Kept {
        let pairing: Pairing
        let replaced: [Pairing]

        /// The pairing whose server, at the address paired with, now presents another key.
        var keyChangedFor: Pairing? {
            replaced.first { $0.address == pairing.address && $0.pin != pairing.pin }
        }

        var keyChanged: Bool {
            keyChangedFor != nil
        }
    }

    /// Keep a new pairing and its token, once both are proven. It takes the place of the pairing with
    /// the same key, and of one at the same address with another key:
    /// - the same key (the server, perhaps at a new address) keeps the old one's id and web data store;
    /// - another key at the same address is another server: the old one goes whole, and its web data
    ///   store is the caller's to remove.
    /// The token is written before anything is removed, so a failure leaves the old pairings as they were.
    @discardableResult
    func add(_ pairing: Pairing, token: String) throws -> Kept {
        var kept = pairing
        let sameKey = pairings.first { $0.pin == pairing.pin }
        let sameAddress = pairings.first { $0.address == pairing.address && $0.pin != pairing.pin }
        if let sameKey {
            kept.id = sameKey.id
            kept.storeId = sameKey.storeId
        }
        try secrets.set(token, for: kept.id.uuidString)
        let replaced = [sameKey, sameAddress].compactMap { $0 }
        for old in replaced {
            pairings.removeAll { $0.id == old.id }
            if old.id != kept.id { secrets.remove(old.id.uuidString) }
        }
        pairings.append(kept)
        save()
        current = kept.id
        return Kept(pairing: kept, replaced: replaced)
    }

    /// Keep a pairing's newer profile, as the server gave it at a start.
    func update(_ id: UUID, profileJSON: Data) {
        guard let i = pairings.firstIndex(where: { $0.id == id }) else { return }
        pairings[i].profileJSON = profileJSON
        save()
    }

    /// Forget a pairing and its token. Its web data store is the caller's to remove.
    func forget(_ id: UUID) {
        pairings.removeAll { $0.id == id }
        secrets.remove(id.uuidString)
        if current == id {
            current = pairings.count == 1 ? pairings[0].id : nil
        }
        save()
    }

    private func save() {
        if let data = try? JSONEncoder().encode(pairings) {
            defaults.set(data, forKey: key)
        }
    }
}
