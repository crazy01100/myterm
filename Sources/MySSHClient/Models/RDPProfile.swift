import Foundation

/// Only portable settings. A saved profile has neither a client path nor credentials.
struct RDPProfile: Identifiable, Codable, Hashable, Sendable {
    var id = UUID()
    var name = ""
    var hostname = ""
    var port = 3389
    var account = ""
    var groupID: UUID?
    var notes = ""
    // Follows the encrypted profile across devices. Rotates only on retarget,
    // including A → B → A. Older cards initially have no generation.
    var logTargetGeneration: UUID?

    var displayName: String { name.isEmpty ? hostname : name }
    var endpoint: String { hostname.contains(":") ? "[\(hostname)]:\(port)" : "\(hostname):\(port)" }
    var detail: String { account.isEmpty ? endpoint : "\(account) · \(endpoint)" }
    var searchKeywords: String { "RDP 遠端桌面 \(hostname) \(account)" }

    func request(display: RDPConnectionRequest.Display = .client) throws -> RDPConnectionRequest {
        try .init(host: hostname, port: String(port), account: account, display: display)
    }
    func validated() throws -> Self {
        let target = try request()
        var result = self
        result.hostname = target.host
        result.account = target.account
        result.name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard result.name.count <= 256, result.name.rangeOfCharacter(from: .controlCharacters) == nil,
              result.name.rangeOfCharacter(from: .newlines) == nil, notes.utf8.count <= 8192 else {
            throw RDPStoreError.invalidText
        }
        return result
    }
    func sameTarget(as other: Self) -> Bool {
        hostname == other.hostname && port == other.port && account == other.account
    }
}

enum RDPStoreError: LocalizedError {
    case invalid, invalidText, capacity, changed, conflict, storage
    var errorDescription: String? {
        switch self {
        case .invalid: "無法驗證 RDP 資料，已保留現有內容。"
        case .invalidText: "名稱限單行 256 字，備註最多 8 KiB。"
        case .capacity: "RDP 設定已達容量限制，請先檢查現有設定。"
        case .changed: "主機或帳號已變更，請重新確認後再操作。"
        case .conflict: "有 RDP 主機衝突，請到主機頁檢視。"
        case .storage: "無法安全讀寫 RDP 設定，已保留原檔。"
        }
    }
}

struct RDPSelection: Identifiable, Hashable {
    let profile: RDPProfile
    let generation: UUID
    let version: UUID
    var id: UUID { profile.id }
}

/// Every entry retains the exact last acknowledged server value, including deletions.
/// A conflicting local edit or deletion stays pending until the owner decides.
struct RDPEntry: Identifiable, Codable, Equatable {
    let id: UUID
    var value: RDPProfile?
    var baseline: RDPProfile?
    var revision: UInt64 = 0
    var conflict = false
    var confirmTarget = false
    var version = UUID()
    // Opaque revision IDs only. Neither this file nor a selection carries secret bytes.
    var passwordID: UUID?
    var baselinePasswordID: UUID?
    var pending: Bool { value != baseline || passwordID != baselinePasswordID || revision == 0 }
}

struct RDPRemoteValue: Equatable {
    let id: UUID
    let value: RDPProfile?
    let revision: UInt64
    var passwordID: UUID?
    // Transient, only for the authenticated encrypted record. Never Codable here.
    var password: Data?

    func validatePassword() throws {
        guard let password, let value, !value.account.isEmpty, passwordID != nil,
              !password.isEmpty, password.count <= 4096, !password.contains(0),
              String(data: password, encoding: .utf8) != nil else {
            if passwordID == nil && self.password == nil { return }
            throw RDPStoreError.invalid
        }
    }
}

enum RDPResolution { case local, remote, both }

struct RDPPartition: Codable, Equatable {
    var entries: [RDPEntry] = []
    static let limit = 6000

    func validate() throws {
        guard entries.count <= Self.limit, entries.compactMap(\.value).count <= 500 else {
            throw RDPStoreError.capacity
        }
        guard Set(entries.map(\.id)).count == entries.count else { throw RDPStoreError.invalid }
        for entry in entries {
            guard entry.passwordID == nil || entry.value?.account.isEmpty == false,
                  entry.baselinePasswordID == nil || entry.baseline?.account.isEmpty == false,
                  entry.revision < UInt64(Int64.max),
                  entry.revision > 0 || (entry.baseline == nil && !entry.conflict),
                  entry.baseline != nil || entry.revision == 0 || entry.value == nil || entry.conflict
            else { throw RDPStoreError.invalid }
            for p in [entry.value, entry.baseline].compactMap({ $0 }) {
                guard p.id == entry.id, try p.validated() == p else { throw RDPStoreError.invalid }
            }
        }
    }

    func merging(_ cloud: [RDPRemoteValue]) throws -> Self {
        guard cloud.count <= Self.limit, Set(cloud.map(\.id)).count == cloud.count else { throw RDPStoreError.invalid }
        let incoming = Dictionary(uniqueKeysWithValues: cloud.map { ($0.id, $0) })
        for old in entries where old.revision > 0 {
            guard let new = incoming[old.id], new.revision >= old.revision,
                  new.revision != old.revision || (new.value == old.baseline && new.passwordID == old.baselinePasswordID),
                  old.baselinePasswordID == nil || old.baselinePasswordID != new.passwordID ||
                    new.value.map({ old.baseline?.sameTarget(as: $0) == true }) == true,
                  old.baseline != nil || new.value == nil else { throw RDPStoreError.invalid }
        }
        var result = self
        let indices = Dictionary(uniqueKeysWithValues: entries.indices.map { (entries[$0].id, $0) })
        for remote in cloud {
            try remote.validatePassword()
            guard remote.revision > 0, remote.revision < UInt64(Int64.max) else { throw RDPStoreError.invalid }
            guard let i = indices[remote.id] else {
                result.entries.append(.init(id: remote.id, value: remote.value, baseline: remote.value,
                                            revision: remote.revision, confirmTarget: remote.value != nil,
                                            passwordID: remote.passwordID, baselinePasswordID: remote.passwordID))
                continue
            }
            var local = entries[i]
            guard local.revision != remote.revision else { continue }
            if local.value == remote.value && local.passwordID == remote.passwordID {
                local.conflict = false
            } else if !local.pending && !local.conflict {
                if let target = remote.value, local.value?.sameTarget(as: target) != true {
                    local.confirmTarget = true
                }
                local.value = remote.value
                local.passwordID = remote.passwordID
            } else if remote.value != local.baseline || remote.passwordID != local.baselinePasswordID || local.revision == 0 {
                local.conflict = true
            }
            local.baseline = remote.value
            local.baselinePasswordID = remote.passwordID
            local.revision = remote.revision
            local.version = UUID()
            result.entries[i] = local
        }
        try result.validate()
        return result
    }

    mutating func resolve(_ original: RDPEntry, choice: RDPResolution) throws {
        guard let index = entries.firstIndex(of: original), original.conflict else { throw RDPStoreError.changed }
        var entry = original
        if choice == .both || (choice == .local && entry.baseline == nil) {
            guard var copy = entry.value else { throw RDPStoreError.changed }
            copy.id = UUID()
            entries.append(.init(id: copy.id, value: copy, confirmTarget: true, passwordID: original.passwordID))
        }
        if choice != .local || entry.baseline == nil {
            entry.value = entry.baseline
            entry.passwordID = entry.baselinePasswordID
            entry.confirmTarget = entry.value != nil
        }
        entry.conflict = false
        entry.version = UUID()
        entries[index] = entry
    }
}
