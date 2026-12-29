import SwiftUI

struct RDPConnectionPresentation: ViewModifier {
    @ObservedObject var flow: RDPConnectionFlow

    func body(content: Content) -> some View {
        content
            #if MYTERM_RDP_P4
            .environmentObject(flow)
            #endif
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
        #if MYTERM_RDP_P4
        var native = false
        #endif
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
        #if MYTERM_RDP_P4
        if RDPDesktopPreferences.useNative || RDPDesktopSessions.shared.phase(selected) != nil {
            openDesktop(selected, store: store)
            return
        }
        #endif
        openWindows(selected, store: store)
    }

    #if MYTERM_RDP_P4
    func openDesktop(_ selection: RDPSelection, store: RDPProfileStore) {
        guard RDPDesktopEngine.supported, task == nil, prompt == nil else { return }
        toast?.cancel()
        status = nil
        do {
            let item = try store.current(selection)
            if item.confirmTarget {
                prompt = Prompt(selection: selection, clients: [], changed: true, native: true)
                return
            }
            try launchDesktop(selection, store: store, reviewed: false)
        } catch { handle(error) }
    }

    func acceptDesktop(_ request: Prompt, store: RDPProfileStore) {
        guard request.native, prompt?.id == request.id, task == nil else { return }
        prompt = nil
        do { try launchDesktop(request.selection, store: store, reviewed: true) }
        catch { handle(error) }
    }

    private func launchDesktop(_ item: RDPSelection, store: RDPProfileStore, reviewed: Bool) throws {
        try RDPDesktopSessions.shared.open(item, in: store, reviewed: reviewed,
                                           gpu: RDPDesktopPreferences.useGPU) { [weak self] message in
            self?.error = message
        }
    }
    #endif

    func openWindows(_ selected: RDPSelection, store: RDPProfileStore) {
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
        status = "正在開啟 Windows App…"
        let request = try selected.profile.request(display: .preferred)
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
            #if MYTERM_RDP_P4
            if !prompt.native { certificateNotice }
            #else
            certificateNotice
            #endif
            HStack {
                Spacer()
                Button("取消") { flow.prompt = nil }.keyboardShortcut(.cancelAction)
                #if MYTERM_RDP_P4
                if prompt.native {
                    Button("以 MyTerm 開啟") { flow.acceptDesktop(prompt, store: store) }
                        .buttonStyle(.borderedProminent)
                } else { openWindows }
                #else
                openWindows
                #endif
            }
        }.padding(24).frame(width: 480)
    }
    private var certificateNotice: some View {
        Text("請在 Windows App 核對遠端憑證。這裡的確認不會變更憑證信任。")
            .foregroundStyle(.secondary).font(.callout)
    }

    private var openWindows: some View {
        Button("以 Windows App 開啟") {
            if let client = selected { flow.accept(prompt, client: client, store: store) }
        }.buttonStyle(.borderedProminent).disabled(selected == nil)
    }

    private var selected: WindowsAppClient? {
        prompt.clients.count == 1 ? prompt.clients.first : prompt.clients.first { $0.url == chosen }
    }
}
