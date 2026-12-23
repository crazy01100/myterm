import SwiftUI

struct RDPConnectionPresentation: ViewModifier {
    @ObservedObject var flow: RDPConnectionFlow

    func body(content: Content) -> some View {
        content
            .sheet(item: $flow.prompt) { RDPConfirmation(prompt: $0, flow: flow) }
            .alert("遠端桌面", isPresented: Binding(
                get: { flow.error != nil }, set: { if !$0 { flow.error = nil } }
            )) { Button("好") { flow.error = nil } } message: { Text(flow.error ?? "") }
            .overlay(alignment: .bottom) {
                if let status = flow.status {
                    Text(status).padding(10).background(.regularMaterial, in: Capsule())
                        .padding().allowsHitTesting(false)
                }
            }
            .onReceive(NotificationCenter.default.publisher(for: NSApplication.willTerminateNotification)) { _ in
                flow.finish()
            }
    }
}

@MainActor
final class RDPConnectionFlow: ObservableObject {
    struct Prompt: Identifiable {
        let id = UUID()
        let selection: RDPSelection
        let clients: [WindowsAppClient]
        let changed: Bool
    }
    @Published var prompt: Prompt?
    @Published private(set) var status: String?
    @Published var error: String?
    private let launcher = WindowsAppLauncher()
    private var task: Task<Void, Never>?
    private var toast: Task<Void, Never>?

    init() {
        launcher.cleanupFailed = { [weak self] in self?.error = RDPHandoffError.cleanup.localizedDescription }
    }

    func start(_ selected: RDPSelection, store: RDPProfileStore) {
        guard task == nil, prompt == nil else { return }
        toast?.cancel()
        status = "正在檢查 Windows App…"
        task = Task {
            defer { task = nil }
            do {
                _ = try store.current(selected)
                let clients = await WindowsAppClient.discover()
                try Task.checkCancellation()
                let entry = try store.current(selected)
                guard let first = clients.first else { throw RDPHandoffError.untrusted }
                if entry.confirmTarget || clients.count > 1 {
                    status = nil
                    prompt = Prompt(selection: selected, clients: clients, changed: entry.confirmTarget)
                } else {
                    try await launch(selected, client: first, store: store)
                }
            } catch { handle(error) }
        }
    }

    func accept(_ request: Prompt, client: WindowsAppClient, store: RDPProfileStore) {
        guard task == nil, prompt?.id == request.id, request.clients.contains(client) else { return }
        prompt = nil
        task = Task {
            defer { task = nil }
            do {
                try await launch(request.selection, client: client, store: store)
                if request.changed { try store.confirm(request.selection) }
            } catch { handle(error) }
        }
    }

    private func launch(_ selected: RDPSelection, client: WindowsAppClient, store: RDPProfileStore) async throws {
        let display = UserDefaults.standard.string(forKey: "rdp.display.v1")
            .flatMap(RDPConnectionRequest.Display.init(rawValue:)) ?? .client
        status = "正在開啟 Windows App…"
        let request = try selected.profile.request(display: display)
        try await launcher.open(request, using: client) {
            _ = try store.current(selected)
        }
        try Task.checkCancellation()
        status = "已交給 Windows App"
        toast = Task {
            try? await Task.sleep(for: .seconds(3))
            if !Task.isCancelled { status = nil }
        }
    }

    private func handle(_ failure: Error) {
        status = nil
        guard !(failure is CancellationError) else { return }
        error = (failure as? LocalizedError)?.errorDescription ?? "無法開啟遠端桌面。"
    }

    func cancel() {
        task?.cancel()
        toast?.cancel()
        status = nil
        prompt = nil
    }
    func finish() { cancel(); launcher.finish() }
}

struct RDPConfirmation: View {
    let prompt: RDPConnectionFlow.Prompt
    @ObservedObject var flow: RDPConnectionFlow
    @EnvironmentObject private var store: RDPProfileStore
    @State private var chosen: URL?

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label("確認遠端桌面", systemImage: "desktopcomputer").font(.title2.bold())
            if prompt.changed {
                Text("這是從另一台 Mac 同步的新目標或變更。請先核對主機與帳號。")
            }
            LabeledContent("主機", value: prompt.selection.profile.endpoint)
            LabeledContent("帳號", value: prompt.selection.profile.account.isEmpty ? "連線時輸入" : prompt.selection.profile.account)
            if prompt.clients.count > 1 {
                Picker("Windows App", selection: $chosen) {
                    Text("選擇已驗證的用戶端").tag(URL?.none)
                    ForEach(prompt.clients, id: \.url) { option in
                        Text("\(option.version) · \(option.url.path)").tag(Optional(option.url))
                    }
                }
            }
            Text("請在 Windows App 核對遠端憑證。這裡的確認不會變更憑證信任。")
                .foregroundStyle(.secondary).font(.callout)
            HStack {
                Spacer()
                Button("取消") { flow.prompt = nil }.keyboardShortcut(.cancelAction)
                Button("以 Windows App 開啟") {
                    if let client = selected { flow.accept(prompt, client: client, store: store) }
                }.buttonStyle(.borderedProminent).disabled(selected == nil)
            }
        }.padding(24).frame(width: 480)
    }
    private var selected: WindowsAppClient? {
        prompt.clients.count == 1 ? prompt.clients.first : prompt.clients.first { $0.url == chosen }
    }
}
