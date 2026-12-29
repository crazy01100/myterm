import Foundation

/// Stored as one authenticated value in the same local vault as SSH. The profile file
/// contains only random revision identifiers. Keys bind the exact account and endpoint.
struct RDPPasswordVault {
    struct Slot: Hashable, Codable {
        let owner: String
        let card, revision: UUID
        let host, account: String
        let port: Int

        init?(_ owner: String, _ profile: RDPProfile?, _ revision: UUID?) {
            guard let profile, let revision, !profile.account.isEmpty else { return nil }
            self.owner = owner
            card = profile.id
            host = profile.hostname
            port = profile.port
            account = profile.account
            self.revision = revision
        }
    }

    struct Item: Codable, Equatable {
        let bytes: Data
        // Device-local, never uploaded. A match cannot authorize a TLS certificate.
        var peer: String?
        var rejected = false
    }

    typealias Contents = [Slot: Item]
    let load: () throws -> Data?
    let persist: (Data) throws -> Void

    func read() throws -> Contents {
        guard var data = try load() else { return [:] }
        defer { data.resetBytes(in: data.indices) }
        return try PropertyListDecoder().decode(Contents.self, from: data)
    }

    func write(_ contents: Contents) throws {
        var data = try PropertyListEncoder().encode(contents)
        defer { data.resetBytes(in: data.indices) }
        try persist(data)
        guard try load() == data else { throw RDPStoreError.storage }
    }

    /// Write additions before publishing references. A crash leaves at most
    /// unreferenced encrypted versions, never a new password at an old key.
    func commit(old: Set<Slot>, new: Set<Slot>, additions: Contents, publish: () throws -> Void) throws {
        let original = try read()
        var staged = original
        for (slot, item) in additions where new.contains(slot) {
            if let existing = original[slot] {
                guard existing.bytes == item.bytes else { throw RDPStoreError.invalid }
            } else {
                var next = item
                if let prior = old.first(where: {
                    $0.card == slot.card && $0.owner == slot.owner && $0.host == slot.host &&
                    $0.port == slot.port && $0.account == slot.account && original[$0]?.peer != nil
                }) {
                    next.peer = original[prior]?.peer
                }
                staged[slot] = next
            }
        }
        guard new.isSubset(of: Set(staged.keys)) else { throw RDPStoreError.storage }
        do {
            if original != staged { try write(staged) }
            try publish()
        } catch {
            if original != staged { try write(original) }
            throw error
        }
        // Limit pruning to retired revisions in this exact transaction. Unknown
        // slots may belong to an interrupted write and cannot be used by the profile.
        let removed = old.subtracting(new)
        let live = staged.filter { !removed.contains($0.key) }
        if live != staged { try write(live) }
    }
}
