import SwiftUI
import UniformTypeIdentifiers

struct HostEditorView: View {
    @EnvironmentObject private var store: HostStore
    @EnvironmentObject private var desktops: RDPProfileStore
    @Environment(\.dismiss) private var dismiss
    @State private var draft: HostEditorDraft
    @State private var generation: UUID?
    @State private var errorMessage: String?
    @State private var display = RDPConnectionRequest.Display.preferred

    init(profile: HostProfile?, defaultGroupID: UUID? = nil, preferRDP: Bool = false) {
        _draft = State(initialValue: HostEditorDraft(profile: profile, defaultGroupID: defaultGroupID,
                                                     preferRDP: preferRDP))
    }

    init(editing selection: RDPSelection) {
        _draft = State(initialValue: HostEditorDraft(editing: selection))
    }

    var body: some View {
        VStack(spacing: 0) {
            Text(draft.isNew ? "新增主機" : "編輯主機")
                .font(.title2.weight(.semibold))
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding()

            Form {
                hostFields
                switch draft.service {
                case .ssh:
                    SSHHostOptions(profile: $draft.ssh, password: $draft.password,
                                   hasDefaultUsername: draft.hasDefaultUsername, errorMessage: $errorMessage)
                case .rdp:
                    RDPHostOptions(display: $display)
                }
            }
            .formStyle(.grouped)
            .autocorrectionDisabled()

            if let errorMessage {
                Text(errorMessage).foregroundStyle(.red).font(.callout).padding(.horizontal)
            }
            HStack {
                if draft.service == .rdp {
                    Label(desktops.syncEnabled ? "設定與已儲存密碼將加密同步" : "儲存在這台 Mac",
                          systemImage: desktops.syncEnabled ? "icloud" : "internaldrive")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Button("取消") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("儲存") { save() }.keyboardShortcut(.defaultAction)
            }
            .padding()
        }
        .frame(width: 580, height: 700)
        .onDisappear { draft.clearInput() }
        .onAppear { if generation == nil { generation = desktops.generation } }
    }

    #if MYTERM_RDP_P4
    @ViewBuilder private var rdpPasswordField: some View {
        let saved = draft.originalRDP.flatMap { try? desktops.current($0) }?.passwordID != nil &&
            (try? draft.rdpProfile()).map { draft.originalRDP?.profile.sameTarget(as: $0) == true } == true
        LabeledContent("MyTerm 密碼") {
            if draft.removeRDPPassword {
                Text("儲存後移除").foregroundStyle(.secondary)
                Button("復原") { draft.clearInput() }.buttonStyle(.link)
            } else {
                SecureField(saved ? "留空保留原密碼" : "選填", text: $draft.password)
                    .labelsHidden().multilineTextAlignment(.trailing)
                if saved {
                    Button("移除", role: .destructive) {
                        draft.password = ""
                        draft.removeRDPPassword = true
                    }.buttonStyle(.link)
                }
            }
        }
    }
    #endif

    private var hostFields: some View {
        Section("主機") {
            TextField("名稱", text: $draft.name, prompt: Text("選填，空白時顯示主機位址"))
            TextField("主機位址或 IP", text: $draft.hostname)
            if draft.isNew {
                LabeledContent("連線方式") {
                    Picker("連線方式", selection: Binding(
                        get: { draft.service },
                        set: { draft.select($0); errorMessage = nil }
                    )) {
                        ForEach(HostEditorDraft.Service.allCases, id: \.self) { service in
                            Text(service.rawValue).tag(service)
                        }
                    }
                    .labelsHidden()
                    .pickerStyle(.segmented)
                    .frame(width: 180)
                }
            } else {
                LabeledContent("連線方式", value: draft.service.rawValue)
            }
            LabeledContent("連接埠") {
                HStack(spacing: 10) {
                    Button("預設 \(draft.service.defaultPort)") { draft.port = draft.service.defaultPort }
                        .buttonStyle(.link)
                        .font(.callout)
                        .disabled(draft.port == draft.service.defaultPort)
                        .help("恢復預設連接埠")
                    TextField("連接埠", text: $draft.port)
                        .labelsHidden()
                        .multilineTextAlignment(.trailing)
                        .frame(width: 80)
                }
            }
            TextField("帳號（選填）", text: $draft.account,
                      prompt: Text(draft.service == .ssh ? "預設使用者名稱" : "網域\\帳號 或 帳號@網域"))
            #if MYTERM_RDP_P4
            if draft.service == .rdp && draft.hasDefaultUsername && RDPHostOptions.usesSettings {
                rdpPasswordField
            }
            #endif
            Picker("群組", selection: $draft.groupID) {
                Text("未分類").tag(Optional<UUID>.none)
                if let id = draft.groupID, store.group(id: id) == nil {
                    Text("等待群組同步").tag(Optional(id))
                }
                ForEach(store.groupChoices()) { choice in
                    Text(choice.path).tag(Optional(choice.id))
                }
            }
            TextField("備註", text: $draft.notes, prompt: Text("請勿填入密碼"), axis: .vertical)
                .lineLimit(2...5)
        }
    }

    private func save() {
        do {
            if let id = draft.groupID, id != draft.originalRDP?.profile.groupID,
               store.group(id: id) == nil { throw GroupStoreError.missingGroup }
            switch draft.service {
            case .ssh:
                try store.save(draft.sshProfile(), password: draft.newSSHPassword)
            case .rdp:
                guard let generation else { throw RDPStoreError.changed }
                try desktops.save(draft.rdpProfile(), replacing: draft.originalRDP, generation: generation,
                                  password: draft.newRDPPassword, removePassword: draft.removeRDPPassword)
                // Only the Windows-only editor owns a display preference.
                if !RDPHostOptions.usesSettings {
                    UserDefaults.standard.set(display.rawValue, forKey: RDPConnectionRequest.Display.preferenceKey)
                }
            }
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}

private struct SSHHostOptions: View {
    @Binding var profile: HostProfile
    @Binding var password: String
    let hasDefaultUsername: Bool
    @Binding var errorMessage: String?
    @State private var showingKeyPicker = false
    @State private var capability: SSHCapabilityQueryResult?
    @State private var checkingCapability = false

    var body: some View {
        Section("驗證") {
            Picker("驗證方式", selection: $profile.authenticationMethod) {
                ForEach(AuthenticationMethod.allCases) { method in
                    Text(method.title).tag(method)
                }
            }
            if profile.authenticationMethod == .password && hasDefaultUsername {
                SecureField(
                    KeychainStore.containsPassword(for: profile.id) ? "輸入新密碼；留空保留原密碼" : "密碼",
                    text: $password
                )
            } else if profile.authenticationMethod == .privateKey {
                HStack {
                    TextField("私鑰檔案", text: $profile.privateKeyPath)
                    Button("選擇…") { showingKeyPicker = true }
                }
            }
        }
        .fileImporter(
            isPresented: $showingKeyPicker,
            allowedContentTypes: [.data],
            allowsMultipleSelection: false
        ) { result in
            if case .success(let urls) = result, let url = urls.first {
                profile.privateKeyPath = url.path
            }
        }

        Section("連線演算法") {
            Toggle("要求後量子金鑰交換", isOn: Binding(
                get: { SSHPostQuantumPolicy.requiredAlgorithms(for: profile) != nil },
                set: { requested in
                    do { profile = try SSHPostQuantumPolicy.settingRequired(requested, for: profile); errorMessage = nil }
                    catch { errorMessage = error.localizedDescription }
                }
            ))
            HStack {
                Text(capabilityDescription).font(.caption)
                Spacer()
                Button("重新檢查") { Task { await refreshCapability() } }.disabled(checkingCapability)
            }
            if case .available(let capability) = capability {
                DisclosureGroup("支援資訊") {
                    Text(capability.version).font(.caption).textSelection(.enabled)
                    ForEach(capability.postQuantumAlgorithms, id: \.self) { name in
                        Text(name).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                    }
                }
            }
            Picker("模式", selection: $profile.algorithmMode) {
                ForEach(AlgorithmMode.allCases) { mode in Text(mode.title).tag(mode) }
            }
            .disabled(SSHPostQuantumPolicy.requiredAlgorithms(for: profile) != nil)
            if profile.algorithmMode == .rsaCompatibility {
                Label("只對這台主機額外允許 ssh-rsa。", systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
            } else if profile.algorithmMode == .custom {
                Label("自訂或舊式演算法可能降低連線安全性，只應用於已知設備。", systemImage: "exclamationmark.shield.fill")
                    .foregroundStyle(.orange)
                TextField("Host Key Algorithms", text: $profile.customAlgorithms.hostKeyAlgorithms)
                TextField("Public Key Algorithms", text: $profile.customAlgorithms.publicKeyAlgorithms)
                TextField("Key Exchange Algorithms", text: $profile.customAlgorithms.keyExchangeAlgorithms)
                    .disabled(SSHPostQuantumPolicy.requiredAlgorithms(for: profile) != nil)
                TextField("Ciphers", text: $profile.customAlgorithms.ciphers)
            }
        }
        .task { await refreshCapability() }
    }

    private var capabilityDescription: String {
        if checkingCapability { return "正在檢查本機能力…" }
        if case .available(let value) = capability {
            return value.postQuantumAlgorithms.isEmpty ? "本機不支援後量子金鑰交換" : "本機支援後量子金鑰交換"
        }
        return "暫時無法檢查本機能力"
    }

    private func refreshCapability() async {
        guard !checkingCapability else { return }
        checkingCapability = true
        defer { checkingCapability = false }
        let result = await SSHCapabilityService.shared.query(forceRefresh: true)
        if !Task.isCancelled { capability = result }
    }
}
