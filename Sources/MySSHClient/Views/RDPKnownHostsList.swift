#if MYTERM_RDP_P4
import SwiftUI

struct RDPKnownHostsList: View {
    typealias Change = RDPKnownHosts.Change
    private struct Request: Identifiable {
        let id = UUID()
        let action: Change
        let row: RDPKnownHost
    }

    let search: String
    @ObservedObject var profiles: RDPProfileStore
    @State private var rows = [RDPKnownHost]()
    @State private var request: Request?
    @State private var auth: LocalUserAuthentication?
    @State private var failure: String?
    @State private var unavailable = false
    @State private var closing = Set<UUID>()
    private let store = RDPKnownHosts.shared

    private func names(_ key: RDPTrustKey) -> String {
        profiles.selections.compactMap { item -> String? in
            guard let target = try? item.profile.request(), RDPTrustKey(target) == key,
                  !item.profile.name.isEmpty else { return nil }
            return item.profile.name
        }.sorted().joined(separator: "、")
    }

    private var filtered: [RDPKnownHost] {
        guard !search.isEmpty else { return rows }
        let hex = search.lowercased().filter { !$0.isWhitespace && $0 != ":" }
        return rows.filter { row in
            row.id.label.localizedCaseInsensitiveContains(search) ||
            names(row.id).localizedCaseInsensitiveContains(search) ||
            (!hex.isEmpty && (row.peer.hash.contains(hex) || row.pending?.hash.contains(hex) == true))
        }
    }

    var body: some View {
        Group {
            if unavailable {
                ContentUnavailableView("無法讀取本機信任紀錄", systemImage: "lock.trianglebadge.exclamationmark")
            } else if rows.isEmpty {
                ContentUnavailableView("尚未記住 RDP 主機", systemImage: "checkmark.shield")
            } else if filtered.isEmpty {
                ContentUnavailableView.search(text: search)
            } else {
                List(filtered) { row in
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Label(row.id.label, systemImage: row.blocked ? "hand.raised.fill" : "desktopcomputer")
                                .font(.headline).textSelection(.enabled)
                            Text(names(row.id)).foregroundStyle(.secondary).lineLimit(1)
                            Spacer()
                            if row.blocked { Text("已封鎖").foregroundStyle(.red) }
                            if row.pending != nil {
                                Text(row.requiresReconnect ? "待重新連線核對" : "憑證已變更").foregroundStyle(.orange)
                            }
                            Menu("管理") {
                                if row.pending != nil && !row.requiresReconnect {
                                    Button(Change.rotate.rawValue) { ask(.rotate, row) }.disabled(!row.replaceable)
                                }
                                let action: Change = row.blocked ? .unblock : .block
                                Button(action.rawValue) { ask(action, row) }
                                Button("忘記", role: .destructive) { ask(.forget, row) }
                                    .disabled(row.blocked || row.pending != nil)
                            }
                            .fixedSize().disabled(auth != nil)
                        }
                        details(row.peer, title: row.pending == nil ? "SHA-256" : "原 SHA-256")
                        if let next = row.pending { details(next, title: "新 SHA-256") }
                    }
                    .padding(.vertical, 8)
                    .listRowBackground(AppVisualTheme.raisedSurface)
                }
                .listStyle(.inset).scrollContentBackground(.hidden)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .onAppear { reload() }
        .onDisappear { auth?.cancel(); auth = nil }
        .onReceive(store.changed) { scope, _ in if scope == profiles.scope { reload() } }
        .sheet(item: $request) { item in
            VStack(alignment: .leading, spacing: 14) {
                Text(item.action.rawValue + " RDP 主機").font(.title2.bold())
                Text(item.row.id.label).font(.headline)
                details(item.row.peer, title: "已記住的 SHA-256")
                if item.action == .rotate, let next = item.row.pending {
                    details(next, title: "新 SHA-256")
                    Text("請透過可信來源核對新舊指紋與有效期限。下次手動連線會再核對新憑證。")
                }
                HStack {
                    Spacer()
                    Button("取消") { request = nil }.keyboardShortcut(.cancelAction)
                    Button(item.action == .rotate ? "已核對，繼續" : item.action.rawValue) {
                        request = nil
                        authenticate(item)
                    }
                }
            }
            .padding(24).frame(width: 580)
        }
        .alert("無法變更 RDP 信任", isPresented: Binding(
            get: { failure != nil }, set: { if !$0 { failure = nil } })) {
                Button("好") { failure = nil }
            } message: { Text(failure ?? "") }
        .alert("是否中斷已封鎖主機的現有桌面？", isPresented: Binding(
            get: { !closing.isEmpty }, set: { if !$0 { closing.removeAll() } })) {
                Button("保留桌面", role: .cancel) { closing.removeAll() }
                Button("中斷連線", role: .destructive) {
                    RDPDesktopSessions.shared.closeRevoked(closing)
                    closing.removeAll()
                }
            }
    }

    private func details(_ peer: RDPPeer, title: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.caption).foregroundStyle(.secondary)
            Text(peer.hash.uppercased()).font(.system(.callout, design: .monospaced))
                .textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
            Text(date(peer.start) + " – " + date(peer.end))
                .font(.caption).foregroundStyle(peer.current ? Color.secondary : .red)
        }
    }

    private func date(_ seconds: Int64) -> String {
        Date(timeIntervalSince1970: Double(seconds)).formatted(date: .numeric, time: .standard)
    }

    private func reload() {
        do {
            rows = try store.snapshot(profiles.scope).records.sorted { $0.id.label < $1.id.label }
            unavailable = false
        } catch {
            rows = []
            unavailable = true
        }
    }

    private func ask(_ change: Change, _ row: RDPKnownHost) {
        request = Request(action: change, row: row)
    }

    private func authenticate(_ item: Request) {
        let scope = profiles.scope
        let generation = profiles.generation
        let prompt = LocalUserAuthentication(reason: item.action.rawValue + "本機 RDP 主機信任紀錄")
        auth = prompt
        prompt.authenticate { result in
            guard auth === prompt else { return }
            auth = nil
            guard generation == profiles.generation, scope == profiles.scope else { return }
            do {
                if case .failure(.cancelled) = result { return }
                try result.get()
                try store.apply(item.action, to: item.row, scope: scope)
                if item.action == .block {
                    closing = RDPDesktopSessions.shared.revoke(item.row.id, scope: scope)
                }
            } catch {
                failure = "請確認本人驗證、本機保管庫及最新的憑證紀錄。"
                reload()
            }
        }
    }
}
#endif
