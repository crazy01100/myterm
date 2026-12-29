#if MYTERM_RDP_P4
import Foundation

/// A transient projection only. RDP entries never enter the SSH store, codec or sync queue.
enum LocalConnectionItem: Identifiable {
    case ssh(ConnectionAuditRecord)
    case desktop(RDPDesktopRecord, String)
    enum ID: Hashable { case ssh(UUID), desktop(UUID) }
    var id: ID {
        switch self {
        case .ssh(let record): .ssh(record.id)
        case .desktop(let record, _): .desktop(record.id)
        }
    }
    var startedAt: Date {
        switch self {
        case .ssh(let record): record.startedAt
        case .desktop(let record, _): record.startedAt
        }
    }
    static func timeline(ssh: [ConnectionAuditRecord], desktop: [RDPDesktopRecord],
                         profiles: [RDPSelection], search: String,
                         includeSSH: (ConnectionAuditStatus) -> Bool,
                         includeDesktop: (RDPDesktopRecord.State) -> Bool) -> [Self] {
        let query = search.trimmingCharacters(in: .whitespacesAndNewlines)
        let names = Dictionary(uniqueKeysWithValues: profiles.map { ($0.id, $0.profile.name) })
        var rows: [Self] = ssh.compactMap { record in
            guard includeSSH(record.status) else { return nil }
            if !query.isEmpty {
                let detail = "SSH \(record.hostName) \(record.username) \(record.hostname) \(record.port) \(record.sourceDeviceName ?? "")"
                guard detail.localizedCaseInsensitiveContains(query) else { return nil }
            }
            return .ssh(record)
        }
        for row in desktop where includeDesktop(row.state) {
            let name = row.cardName ?? names[row.cardID].map { $0.isEmpty ? "未命名主機" : $0 } ?? "已移除的主機"
            if !query.isEmpty {
                let detail = "RDP \(name) \(row.source?.name ?? "舊版未記錄") \(row.state.title) \(row.reason?.title ?? "")"
                guard detail.localizedCaseInsensitiveContains(query) else { continue }
            }
            rows.append(.desktop(row, name))
        }
        return rows.sorted { $0.startedAt > $1.startedAt }
    }
}
#endif
