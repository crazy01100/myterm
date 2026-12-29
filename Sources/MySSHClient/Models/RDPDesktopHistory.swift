#if MYTERM_RDP_P4
import Foundation
import CryptoKit

extension RDPProfile {
    // Only a comparison token enters history. No password, account, or endpoint
    // fields in a log. Include the card ID so distinct cards cannot share marks.
    var historyTarget: Data {
        let fields = [id.uuidString, logTargetGeneration?.uuidString ?? "", hostname, String(port), account]
        return Data(SHA256.hash(data: Data(fields.joined(separator: "\u{0}").utf8)))
    }
}

/// The locally protected history and encrypted payload use the same limited fields.
struct RDPDesktopRecord: Identifiable, Codable, Equatable {
    enum State: String, Codable {
        case connecting, waiting, connected, completed, unconfirmed, cancelled, failed, interrupted
        var ongoing: Bool { self == .connecting || self == .waiting || self == .connected }
        var title: String {
            switch self {
            case .connecting: "連線中"
            case .waiting, .unconfirmed: "登入未確認"
            case .connected: "已連線"
            case .completed: "已結束"
            case .cancelled: "已取消"
            case .failed: "連線失敗"
            case .interrupted: "連線中斷"
            }
        }
    }
    enum Reason: String, Codable {
        case closed, cancelled, changed, unsupportedAddress, partition, quit, rejected, certificate
        case unavailable, network, lost, invalid, unknown, previousRun
        var title: String {
            switch self {
            case .closed: "主動關閉"
            case .cancelled: "取消連線"
            case .changed: "目標已變更"
            case .unsupportedAddress: "不支援的連線位址"
            case .partition: "已切換帳號分區"
            case .quit: "已離開 MyTerm"
            case .rejected: "主機拒絕登入"
            case .certificate: "憑證或安全連線未通過"
            case .unavailable: "桌面元件無法使用"
            case .network: "無法建立網路連線"
            case .lost: "連線已中斷"
            case .invalid: "無法確認連線狀態"
            case .unknown: "連線未完成"
            case .previousRun: "前次未正常結束"
            }
        }
    }
    let id: UUID // One native attempt, independent of the card and SSH processes.
    let cardID: UUID
    let startedAt: Date
    var confirmedAt: Date?
    var endedAt: Date?
    var state: State = .connecting
    var reason: Reason?
    var source: ConnectionLogSource?
    var cardName: String?
    var target: Data?

    var retentionDate: Date { endedAt ?? startedAt }
    var validSnapshot: Bool {
        if let source {
            guard !source.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  source.name.count <= 128, source.name.utf8.count <= 384,
                  source.name.rangeOfCharacter(from: .controlCharacters) == nil else { return false }
        }
        if let cardName {
            guard !cardName.isEmpty, cardName.utf8.count <= 512,
                  cardName.rangeOfCharacter(from: .controlCharacters) == nil,
                  cardName.rangeOfCharacter(from: .newlines) == nil else { return false }
        }
        return target == nil || target?.count == 32
    }

    func duration(at now: Date) -> TimeInterval? {
        guard let confirmedAt, let end = endedAt ?? (state == .connected ? now : nil) else { return nil }
        return max(0, end.timeIntervalSince(confirmedAt))
    }

    var valid: Bool {
        guard validSnapshot, startedAt.timeIntervalSinceReferenceDate.isFinite,
              (confirmedAt ?? startedAt).timeIntervalSinceReferenceDate.isFinite,
              (endedAt ?? startedAt).timeIntervalSinceReferenceDate.isFinite,
              (confirmedAt ?? startedAt) >= startedAt,
              (endedAt ?? confirmedAt ?? startedAt) >= (confirmedAt ?? startedAt),
              state.ongoing == (reason == nil) else { return false }
        if reason == .previousRun { return state == .interrupted && endedAt == nil }
        guard state.ongoing == (endedAt == nil) else { return false }
        switch state {
        case .connecting, .waiting: return confirmedAt == nil
        case .connected: return confirmedAt != nil
        case .completed: return confirmedAt != nil && [.closed, .quit, .partition].contains(reason)
        case .interrupted: return confirmedAt != nil || reason == .lost
        case .unconfirmed: return confirmedAt == nil && [.closed, .lost].contains(reason)
        case .cancelled:
            return confirmedAt == nil && [.closed, .cancelled, .changed, .unsupportedAddress, .partition, .quit].contains(reason)
        case .failed:
            return confirmedAt == nil && [.rejected, .certificate, .unavailable, .network, .invalid, .unknown].contains(reason)
        }
    }
}

struct RDPDesktopIndex: Codable, Equatable {
    struct Mark: Equatable, Codable {
        var version: UUID
        let date: Date
    }
    static let limit = 1_000
    static let retention: TimeInterval = 30 * 24 * 60 * 60
    private(set) var schema = 2
    private(set) var records: [RDPDesktopRecord] = []
    // Opaque entry versions prevent a stale disk image from promoting a replacement target.
    private(set) var mostRecent: [String: Mark] = [:]

    var valid: Bool {
        (1...2).contains(schema) && records.count <= Self.limit && mostRecent.count <= 500 &&
        Set(records.map(\.id)).count == records.count && records.allSatisfy(\.valid) &&
        mostRecent.allSatisfy { UUID(uuidString: $0.key)?.uuidString == $0.key && $0.value.date.timeIntervalSinceReferenceDate.isFinite }
    }

    func lastSuccess(_ item: RDPSelection) -> Date? {
        guard let mark = mostRecent[item.id.uuidString], mark.version == item.version else { return nil }
        return mark.date
    }

    mutating func begin(_ id: UUID, card: UUID, at time: Date,
                        profile: RDPProfile? = nil, source: ConnectionLogSource? = nil) {
        guard !records.contains(where: { $0.id == id }) else { return }
        var label = ""
        for character in profile?.name ?? "" {
            guard label.utf8.count + character.utf8.count <= 512 else { break }
            label.append(character)
        }
        records.insert(.init(id: id, cardID: card, startedAt: time, source: source,
                             cardName: profile == nil ? nil : (label.isEmpty ? "未命名主機" : label), target: profile?.historyTarget), at: 0)
        prune(at: time)
    }

    mutating func ready(_ id: UUID) {
        guard let i = records.firstIndex(where: { $0.id == id }), records[i].state == .connecting else { return }
        records[i].state = .waiting
    }

    mutating func login(_ id: UUID, card: RDPSelection, at time: Date) {
        guard let i = records.firstIndex(where: { $0.id == id }), records[i].cardID == card.id,
              records[i].state.ongoing, records[i].confirmedAt == nil else { return }
        let date = max(time, records[i].startedAt)
        records[i].confirmedAt = date
        records[i].state = .connected
        if lastSuccess(card).map({ $0 >= date }) != true {
            mostRecent[card.id.uuidString] = Mark(version: card.version, date: date)
        }
    }

    mutating func end(_ id: UUID, _ reason: RDPDesktopRecord.Reason, at time: Date) {
        guard let i = records.firstIndex(where: { $0.id == id }), records[i].state.ongoing else { return }
        let item = records[i]
        let state: RDPDesktopRecord.State
        if item.confirmedAt != nil {
            state = [.closed, .quit, .partition].contains(reason) ? .completed : .interrupted
        } else {
            switch reason {
            case .cancelled, .changed, .unsupportedAddress, .partition, .quit: state = .cancelled
            case .closed: state = item.state == .waiting ? .unconfirmed : .cancelled
            case .lost where item.state == .waiting: state = .unconfirmed
            case .lost, .previousRun: state = .interrupted
            default: state = .failed
            }
        }
        records[i].state = state
        records[i].reason = reason
        records[i].endedAt = max(time, item.confirmedAt ?? item.startedAt)
    }

    mutating func recover() {
        for i in records.indices where records[i].state.ongoing {
            records[i].state = .interrupted
            records[i].reason = .previousRun
            // No end time or duration can be inferred after an unexpected exit.
        }
    }

    mutating func prune(at time: Date) {
        let cutoff = time.addingTimeInterval(-Self.retention)
        records.removeAll { !$0.state.ongoing && ($0.endedAt ?? $0.startedAt) < cutoff }
        while records.count > Self.limit {
            // Prefer to evict the oldest final record, never an active one when avoidable.
            records.remove(at: records.lastIndex(where: { !$0.state.ongoing }) ?? (records.count - 1))
        }
    }

    /// Compare the entire snapshot before mutating. Never overwrite an in-flight
    /// local attempt with a remote completion or replace a different immutable event.
    mutating func mergeFinal(_ incoming: [RDPDesktopRecord], partition: RDPPartition, now: Date) throws {
        guard Set(incoming.map(\.id)).count == incoming.count else { throw RDPStoreError.invalid }
        var seen = Dictionary(uniqueKeysWithValues: records.map { ($0.id, $0) })
        for record in incoming {
            guard record.valid, !record.state.ongoing,
                  seen[record.id].map({ $0 == record }) ?? true else { throw RDPStoreError.invalid }
            seen[record.id] = record
        }
        let cutoff = now.addingTimeInterval(-Self.retention)
        records = seen.values.filter { $0.state.ongoing || $0.retentionDate >= cutoff }.sorted {
            if $0.startedAt != $1.startedAt { return $0.startedAt > $1.startedAt }
            return $0.id.uuidString > $1.id.uuidString
        }
        absorbSuccesses(partition, reference: now)
        prune(at: now)
    }

    /// Current row versions are device-local. Only a matching target can mint a
    /// local mark. A newer mark survives removal of an expired history entry.
    private mutating func absorbSuccesses(_ partition: RDPPartition, reference: Date) {
        var candidates: [UUID: (UUID, Data)] = [:]
        for row in partition.entries where !row.conflict {
            if let profile = row.value { candidates[row.id] = (row.version, profile.historyTarget) }
        }
        for r in records where !r.state.ongoing {
            guard let date = r.confirmedAt, date <= reference.addingTimeInterval(1),
                  let (version, target) = candidates[r.cardID], r.target == target else { continue }
            let key = r.cardID.uuidString
            if let old = mostRecent[key], old.version == version && old.date >= date { continue }
            mostRecent[key] = Mark(version: version, date: date)
        }
    }

    mutating func reconcile(previous: RDPPartition?, current: RDPPartition, now: Date = Date(), replay: Bool = true) {
        // A Dev.9 event has no endpoint or device snapshot. Only its exact,
        // still-current success mark proves which target was used.
        if schema == 1 && previous == nil {
            schema = 2
            for row in current.entries where !row.conflict {
                guard let mark = mostRecent[row.id.uuidString], row.version == mark.version,
                      let profile = row.value else { continue }
                if let i = records.firstIndex(where: {
                    $0.cardID == row.id && $0.confirmedAt == mark.date && $0.target == nil && $0.source == nil
                }) { records[i].target = profile.historyTarget }
            }
        }
        let old = Dictionary(uniqueKeysWithValues: (previous?.entries ?? []).map { ($0.id, $0) })
        var retained: [String: Mark] = [:]
        for row in current.entries {
            let key = row.id.uuidString
            guard !row.conflict, let profile = row.value, var mark = mostRecent[key] else { continue }
            if let prior = old[row.id] {
                guard prior.version == mark.version, prior.value?.historyTarget == profile.historyTarget else { continue }
                mark.version = row.version
            } else if mark.version != row.version { continue }
            retained[key] = mark
        }
        mostRecent = retained
        if replay { absorbSuccesses(current, reference: now) }
    }
}

/// Both inputs have already been filtered. Stable ties preserve SSH's existing
/// inventory rank and the RDP library's canonical order. Protocol is part of the identity.
enum LibraryHostCard: Identifiable {
    case ssh(HostProfile)
    case rdp(RDPSelection)
    enum ID: Hashable { case ssh(UUID), rdp(UUID) }
    var id: ID {
        switch self {
        case .ssh(let item): .ssh(item.id)
        case .rdp(let item): .rdp(item.id)
        }
    }
    static func merged(ssh: [HostProfile], rdp: [RDPSelection], lastSSH: (UUID) -> Date?,
                       history: RDPDesktopIndex) -> [Self] {
        var cards: [(item: Self, date: Date?)] = ssh.map { (.ssh($0), lastSSH($0.id)) }
        cards.append(contentsOf: rdp.map { (.rdp($0), history.lastSuccess($0)) })
        return cards.sorted { lhs, rhs in
            switch (lhs.date, rhs.date) {
            case let (a?, b?): a > b
            case (_?, nil): true
            default: false
            }
        }.map(\.item)
    }
}
#endif
