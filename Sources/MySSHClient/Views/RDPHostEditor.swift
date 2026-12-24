import SwiftUI

struct RDPHostOptions: View {
    @Binding var display: RDPConnectionRequest.Display

    var body: some View {
        Section("遠端桌面") {
            Picker("顯示方式", selection: $display) {
                ForEach(RDPConnectionRequest.Display.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }
            Label("請在 Windows App 輸入密碼。MyTerm 不會讀取或儲存 RDP 密碼。", systemImage: "lock")
        }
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
