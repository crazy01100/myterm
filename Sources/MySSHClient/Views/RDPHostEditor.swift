import SwiftUI

/// Creation offers a choice, but editing never converts a record across protocols.
struct NewConnectionEditor: View {
    let groupID: UUID?
    @State var rdp: Bool

    var body: some View {
        VStack(spacing: 0) {
            Picker("連線方式", selection: $rdp) {
                Text("SSH").tag(false)
                Text("RDP").tag(true)
            }
            .pickerStyle(.segmented).frame(width: 290).padding(.top, 16)
            if rdp { RDPHostEditor(original: nil, groupID: groupID) }
            else { HostEditorView(profile: nil, defaultGroupID: groupID) }
        }
    }
}

struct RDPHostEditor: View {
    @EnvironmentObject private var profiles: RDPProfileStore
    @EnvironmentObject private var hosts: HostStore
    @Environment(\.dismiss) private var dismiss
    let original: RDPSelection?
    @State private var draft: RDPProfile
    @State private var port: String
    @State private var generation: UUID?
    @State private var message: String?
    @State private var display = UserDefaults.standard.string(forKey: "rdp.display.v1")
        .flatMap(RDPConnectionRequest.Display.init(rawValue:)) ?? .client

    init(original: RDPSelection?, groupID: UUID? = nil) {
        self.original = original
        let initial = original?.profile ?? RDPProfile(groupID: groupID)
        _draft = State(initialValue: initial)
        _port = State(initialValue: String(initial.port))
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Label(original == nil ? "新增遠端桌面" : "編輯遠端桌面", systemImage: "desktopcomputer")
                    .font(.title2.weight(.semibold))
                Spacer()
                Text("RDP").font(.caption.weight(.medium)).foregroundStyle(.secondary)
            }.padding()
            Form {
                Section("Windows 主機") {
                    TextField("名稱（選填）", text: $draft.name)
                    TextField("主機名稱或 IP", text: $draft.hostname)
                    TextField("連接埠", text: $port)
                    TextField("帳號（選填）", text: $draft.account, prompt: Text("網域\\帳號 或 帳號@網域"))
                    Text("請在 Windows App 輸入密碼。MyTerm 不會讀取或儲存 Windows 密碼。")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Section("主機庫") {
                    Picker("群組", selection: $draft.groupID) {
                        Text("未分類").tag(Optional<UUID>.none)
                        if let id = draft.groupID, hosts.group(id: id) == nil {
                            Text("等待群組同步").tag(Optional(id))
                        }
                        ForEach(hosts.groupChoices()) { choice in Text(choice.path).tag(Optional(choice.id)) }
                    }
                    TextField("備註（勿填密碼）", text: $draft.notes, axis: .vertical).lineLimit(2...4)
                }
                Section("這台 Mac 的 RDP 偏好") {
                    Picker("顯示方式", selection: $display) {
                        ForEach(RDPConnectionRequest.Display.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                    }
                    Text("儲存後套用於這台 Mac 的所有 RDP 主機。僅支援內網或 VPN 直連，請核對憑證與分享項目。")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }.formStyle(.grouped).autocorrectionDisabled()
            if let message { Text(message).foregroundStyle(.red).padding(.horizontal) }
            HStack {
                Label(profiles.syncEnabled ? "設定將加密同步" : "儲存在這台 Mac",
                      systemImage: profiles.syncEnabled ? "icloud" : "internaldrive")
                    .font(.caption).foregroundStyle(.secondary)
                Spacer()
                Button("取消") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("儲存") { save() }.keyboardShortcut(.defaultAction)
            }.padding()
        }
        .frame(width: 580, height: 592)
        .onAppear { if generation == nil { generation = profiles.generation } }
    }

    private func save() {
        do {
            guard let generation else { throw RDPStoreError.changed }
            if let id = draft.groupID, id != original?.profile.groupID, hosts.group(id: id) == nil {
                throw GroupStoreError.missingGroup
            }
            let request = try RDPConnectionRequest(host: draft.hostname, port: port, account: draft.account)
            draft.port = request.port
            try profiles.save(draft, replacing: original, generation: generation)
            UserDefaults.standard.set(display.rawValue, forKey: "rdp.display.v1")
            dismiss()
        } catch { message = error.localizedDescription }
    }
}

struct RDPReviewView: View {
    @EnvironmentObject private var store: RDPProfileStore
    @EnvironmentObject private var hosts: HostStore
    @EnvironmentObject private var cloud: CloudAccountStore
    @Environment(\.dismiss) private var dismiss
    @State private var error: String?
    @State private var adopting: [RDPProfile]?
    let generation: UUID

    var body: some View {
        VStack(alignment: .leading) {
            Text("RDP 同步").font(.title2.bold()).padding()
            Form {
                if !store.unbound.isEmpty {
                    Section("尚未加入帳號的本機設定") {
                        if let owner = cloud.state.signedInAccount {
                            LabeledContent("目前帳號", value: owner.email ?? owner.title)
                        }
                        ForEach(store.unbound) { item in
                            summary(item)
                        }
                        Text("這些設定尚未上傳。確認後會移入目前帳號，並透過現有加密同步傳送至其他 Mac。")
                            .foregroundStyle(.secondary)
                        Button("移入目前帳號…") { adopting = store.unbound }
                            .disabled(!store.syncEnabled || cloud.state.signedInAccount == nil)
                    }
                }
                ForEach(store.conflicts) { item in
                    Section("兩台 Mac 都有變更") {
                        LabeledContent("本機") { summary(item.value) }
                        LabeledContent("雲端") { summary(item.baseline) }
                        HStack {
                            Button(item.baseline == nil ? "本機另存新主機" : "採用本機") { resolve(item, .local) }
                            Button("採用雲端") { resolve(item, .remote) }
                            if item.value != nil && item.baseline != nil {
                                Button("兩者都保留") { resolve(item, .both) }
                            }
                        }
                    }
                }
                if store.conflicts.isEmpty && store.unbound.isEmpty { Text("目前沒有待處理的 RDP 設定。") }
            }.formStyle(.grouped)
            HStack {
                if let error { Text(error).foregroundStyle(.red) }
                Spacer()
                Button("完成") { dismiss() }.keyboardShortcut(.cancelAction)
            }.padding()
        }
        .frame(width: 540, height: 440)
        .confirmationDialog("確認將所列的本機 RDP 設定移入目前登入的帳號？",
                            isPresented: Binding(get: { adopting != nil }, set: { if !$0 { adopting = nil } }),
                            titleVisibility: .visible) {
            Button("移入並同步") {
                guard let adopting, let uid = cloud.state.signedInAccount?.uid, let project = cloud.firebaseProjectID,
                      RDPSync.scope(project: project, uid: uid) == store.scope else { return }
                do { try store.adoptLocal(adopting, generation: generation) }
                catch { self.error = error.localizedDescription }
            }
            Button("取消", role: .cancel) { adopting = nil }
        }
        .onChange(of: store.generation) { _, _ in dismiss() }
    }

    @ViewBuilder private func summary(_ value: RDPProfile?) -> some View {
        if let value {
            VStack(alignment: .leading) {
                Text(value.displayName).bold()
                Text(value.detail).textSelection(.enabled)
                Text(value.groupID.map { hosts.groupPath(for: $0) } ?? "未分類")
                if !value.notes.isEmpty { Text(value.notes) }
            }.font(.callout)
        } else { Text("已刪除").foregroundStyle(.red) }
    }

    private func resolve(_ item: RDPEntry, _ choice: RDPResolution) {
        do { try store.resolve(item, generation: generation, choice: choice) }
        catch { self.error = error.localizedDescription }
    }
}
