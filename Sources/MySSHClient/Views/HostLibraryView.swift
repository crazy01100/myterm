import AppKit
import SwiftUI

enum LibraryConnectionID: Hashable {
    case ssh(UUID)
    case rdp(RDPSelection)
}

private enum HostFilter: String, CaseIterable {
    case all = "全部", ssh = "SSH", rdp = "RDP"

    var emptyTitle: String {
        self == .all ? "這個分類還沒有主機" : "沒有 \(rawValue) 主機"
    }
}

extension HostStore {
    func rdpGroupPath(for id: UUID?) -> String {
        guard let id else { return "未分類" }
        return group(id: id) == nil ? "等待群組同步" : groupPath(for: id)
    }
}

enum HostLibrarySelection: Hashable {
    case all
    case group(UUID)
    case ungrouped
    case knownHosts
    case logs
}

private struct HostGroupMoveRequest: Identifiable {
    let id = UUID()
    let hostID: LibraryConnectionID
    let hostName: String
    let sourceGroupName: String
    let targetGroupID: HostGroup.ID?
    let targetGroupName: String
}

private enum HostLibraryDragCoordinateSpace {
    static let name = "host-library-drag"
}

private struct HostGroupCardFramePreferenceKey: PreferenceKey {
    static var defaultValue: [HostGroup.ID: CGRect] = [:]

    static func reduce(
        value: inout [HostGroup.ID: CGRect],
        nextValue: () -> [HostGroup.ID: CGRect]
    ) {
        value.merge(nextValue(), uniquingKeysWith: { _, new in new })
    }
}

private struct HostCardFramePreferenceKey: PreferenceKey {
    static var defaultValue: [LibraryConnectionID: CGRect] = [:]

    static func reduce(
        value: inout [LibraryConnectionID: CGRect],
        nextValue: () -> [LibraryConnectionID: CGRect]
    ) {
        value.merge(nextValue(), uniquingKeysWith: { _, new in new })
    }
}

struct HostLibraryView: View {
    @EnvironmentObject private var hostStore: HostStore
    @EnvironmentObject private var rdp: RDPProfileStore
    #if MYTERM_RDP_P4
    @EnvironmentObject private var rdpFlow: RDPConnectionFlow
    @ObservedObject private var desktopsInUse = RDPDesktopSessions.shared
    @EnvironmentObject private var desktopHistory: RDPDesktopHistoryStore
    #endif
    @State private var filter: HostFilter = .all
    @State private var selectedRDP: UUID?
    @State private var editingRDP: RDPSelection?
    @State private var deletingRDP: RDPSelection?
    @State private var reviewing = false
    @Binding var selection: HostLibrarySelection
    @State private var searchText = ""
    @State private var selectedGroupCardID: HostGroup.ID?
    @State private var targetedDropGroupID: HostGroup.ID?
    @State private var pendingHostMove: HostGroupMoveRequest?
    @State private var groupCardFrames: [HostGroup.ID: CGRect] = [:]
    @State private var hostCardFrames: [LibraryConnectionID: CGRect] = [:]
    @State private var draggedHostID: LibraryConnectionID?
    @State private var hostDragLocation: CGPoint?

    let isActive: Bool
    let onAddHost: (UUID?, Bool) -> Void
    let onOpenRDP: (RDPSelection) -> Void
    let onAddGroup: (UUID?) -> Void
    let onEditHost: (HostProfile) -> Void
    let onConnectHost: (HostProfile) -> Void
    let onConnectOtherAccount: (HostProfile) -> Void
    let onOpenSFTP: (HostProfile) -> Void
    let onDeleteHost: (HostProfile) -> Void
    let onRenameGroup: (HostGroup) -> Void
    let onDeleteGroup: (HostGroup) -> Void
    let onOpenLocalTerminal: () -> Void
    let onOpenSerial: () -> Void

    private var allFilteredHosts: [HostProfile] {
        guard filter != .rdp else { return [] }
        let scopedHosts: [HostProfile]
        switch selection {
        case .all: scopedHosts = hostStore.hosts
        case .group(let id):
            if searchText.isEmpty {
                scopedHosts = hostStore.hosts.filter { $0.groupID == id }
            } else {
                let groupIDs = hostStore.descendantGroupIDs(of: id)
                scopedHosts = hostStore.hosts.filter { $0.groupID.map(groupIDs.contains) == true }
            }
        case .ungrouped: scopedHosts = hostStore.hosts.filter { $0.groupID == nil }
        case .knownHosts, .logs: scopedHosts = []
        }
        let filteredHosts = searchText.isEmpty ? scopedHosts : scopedHosts.filter {
            "SSH".localizedCaseInsensitiveContains(searchText) ||
            $0.displayName.localizedCaseInsensitiveContains(searchText) ||
            $0.hostname.localizedCaseInsensitiveContains(searchText) ||
            $0.username.localizedCaseInsensitiveContains(searchText) ||
            hostStore.groupName(for: $0).localizedCaseInsensitiveContains(searchText)
        }
        return hostStore.hostsByMostRecentConnection(filteredHosts)
    }

    private func groupPath(_ profile: RDPProfile) -> String {
        hostStore.rdpGroupPath(for: profile.groupID)
    }

    private var desktops: [RDPSelection] {
        guard filter != .ssh else { return [] }
        let ids: Set<UUID>?
        switch selection {
        case .all, .ungrouped: ids = nil
        case .group(let id): ids = searchText.isEmpty ? [id] : hostStore.descendantGroupIDs(of: id)
        case .logs, .knownHosts: return []
        }
        return rdp.selections.filter { item in
            let p = item.profile
            if let ids, p.groupID.map(ids.contains) != true { return false }
            if selection == .ungrouped && p.groupID != nil { return false }
            return searchText.isEmpty || [p.displayName, p.detail, groupPath(p), p.searchKeywords]
                .contains { $0.localizedCaseInsensitiveContains(searchText) }
        }.sorted {
            let a = $0.profile, b = $1.profile
            let lhs = groupPath(a) + "\n" + a.displayName + "\n" + a.detail
            let rhs = groupPath(b) + "\n" + b.displayName + "\n" + b.detail
            let order = lhs.localizedStandardCompare(rhs)
            #if MYTERM_RDP_P4
            if order == .orderedSame { return a.id.uuidString < b.id.uuidString }
            #endif
            return order == .orderedAscending
        }
    }

    private func memberCount(_ group: HostGroup) -> Int {
        let ids = hostStore.descendantGroupIDs(of: group.id)
        let ssh = filter == .rdp ? 0 : hostStore.hostCount(in: group.id)
        return ssh + (filter == .ssh ? 0 : rdp.selections.count { $0.profile.groupID.map(ids.contains) == true })
    }

    private var visibleGroups: [HostGroup] {
        let baseGroups: [HostGroup]
        switch selection {
        case .all: baseGroups = hostStore.childGroups(of: nil)
        case .group(let id): baseGroups = hostStore.childGroups(of: id)
        case .ungrouped, .knownHosts, .logs: baseGroups = []
        }
        guard !searchText.isEmpty else { return baseGroups }
        let matches = Set(allFilteredHosts.compactMap(\.groupID) + desktops.compactMap { $0.profile.groupID })
        return baseGroups.filter { group in
            group.name.localizedCaseInsensitiveContains(searchText) ||
            hostStore.groupPath(for: group.id).localizedCaseInsensitiveContains(searchText) ||
            !hostStore.descendantGroupIDs(of: group.id).isDisjoint(with: matches)
        }
    }

    private var pageTitle: String {
        switch selection {
        case .all: "所有主機"
        case .group(let id): hostStore.groupPath(for: id)
        case .ungrouped: "未分類"
        case .knownHosts: "Known Hosts"
        case .logs: "Logs"
        }
    }

    private var selectedGroupAncestry: [HostGroup] {
        guard case .group(let id) = selection else { return [] }
        return hostStore.groupAncestry(for: id)
    }

    private var selectedDefaultGroupID: UUID? {
        if case .group(let id) = selection { return id }
        return nil
    }

    var body: some View {
        Group {
            if selection == .knownHosts {
                KnownHostsView(onReturnToHosts: { selection = .all })
            } else if selection == .logs {
                ConnectionAuditLogView(onReturnToHosts: { selection = .all })
            } else {
                VStack(spacing: 0) {
                    libraryHeader
                    Divider()
                    libraryGrid
                }
                .background(AppVisualTheme.contentBackground)
            }
        }
        .tint(AppVisualTheme.accent)
        .sheet(item: $editingRDP) { HostEditorView(editing: $0) }
        .sheet(isPresented: $reviewing) { RDPReviewView(generation: rdp.generation) }
        .onChange(of: rdp.generation) { _, _ in
            selectedRDP = nil
            editingRDP = nil
            deletingRDP = nil
            reviewing = false
            pendingHostMove = nil
            resetHostDrag()
        }
        .onChange(of: filter) { _, _ in resetHostDrag() }
        .confirmationDialog("刪除這筆 RDP 主機設定？", isPresented: Binding(
            get: { deletingRDP != nil }, set: { if !$0 { deletingRDP = nil } }
        ), titleVisibility: .visible, presenting: deletingRDP) { selected in
            Button("刪除", role: .destructive) {
                do { try rdp.delete(selected) } catch { hostStore.lastError = error.localizedDescription }
            }
            Button("取消", role: .cancel) {}
        } message: { selected in
            Text(deletionMessage(for: selected))
        }
        .onChange(of: hostStore.groups) { _, groups in
            guard case .group(let selectedID) = selection else { return }
            if !groups.contains(where: { $0.id == selectedID }) {
                selection = .all
            }
        }
        .confirmationDialog(
            "移動主機到其他分類？",
            isPresented: Binding(
                get: { pendingHostMove != nil },
                set: { if !$0 { pendingHostMove = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button("移動") { confirmPendingHostMove() }
            Button("取消", role: .cancel) { pendingHostMove = nil }
        } message: {
            if let pendingHostMove {
                Text(
                    "將「\(pendingHostMove.hostName)」從「\(pendingHostMove.sourceGroupName)」移動到「\(pendingHostMove.targetGroupName)」。"
                )
            }
        }
    }

    private func deletionMessage(for item: RDPSelection) -> String {
        var message = "將移除「\(item.profile.displayName)」的主機設定。"
        if rdp.scope != "local" {
            message += rdp.syncEnabled
                ? "刪除也會同步到此帳號的其他 Mac。"
                : "恢復同步後，刪除也會同步到此帳號的其他 Mac。"
        }
        #if MYTERM_RDP_P4
        if let phase = desktopsInUse.phase(item) {
            message += phase == .online ? "已登入的遠端桌面會保持開啟。" : "正在建立的遠端桌面連線會中止。"
        }
        #endif
        return message
    }

    private var libraryHeader: some View {
        VStack(spacing: 12) {
            HStack(spacing: 20) {
                libraryHeading
                Spacer(minLength: 12)
                if let error = rdp.loadError {
                    Text(error).foregroundStyle(.red).font(.caption)
                } else if !rdp.conflicts.isEmpty {
                    Button("RDP 同步待確認", systemImage: "exclamationmark.icloud") { reviewing = true }
                } else if !rdp.unbound.isEmpty {
                    Button("本機 RDP 主機", systemImage: "desktopcomputer") { reviewing = true }
                }
                libraryNavigation
            }
            Divider()
            HStack(spacing: 20) {
                libraryActions
                Picker("主機類型", selection: $filter) {
                    ForEach(HostFilter.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }
                .labelsHidden().pickerStyle(.segmented).frame(width: 188)
                Spacer(minLength: 12)
                librarySearch
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 14)
        .background(AppVisualTheme.raisedSurface)
    }

    private var libraryHeading: some View {
        VStack(alignment: .leading, spacing: 2) {
            libraryBreadcrumb
            Text("\(allFilteredHosts.count + desktops.count) 台主機")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    private var libraryNavigation: some View {
        HStack(spacing: 8) {
            Button("Known Hosts", systemImage: "checkmark.shield") {
                selection = .knownHosts
            }
            Button("Logs", systemImage: "clock.arrow.circlepath") {
                selection = .logs
            }
        }
        .buttonStyle(.bordered)
        .fixedSize()
    }

    private var librarySearch: some View {
        HStack(spacing: 6) {
            Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
            TextField("搜尋主機", text: $searchText)
                .textFieldStyle(.plain)
                .frame(width: 220)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .background(AppVisualTheme.subtleSurface, in: .rect(cornerRadius: 8))
    }

    private var libraryActions: some View {
        HStack(spacing: 10) {
            Menu {
                Button("新增主機", systemImage: "plus.rectangle.on.folder") {
                    onAddHost(selectedDefaultGroupID, filter == .rdp)
                }
                Button(
                    selectedDefaultGroupID == nil ? "新增群組" : "新增子群組",
                    systemImage: "folder.badge.plus"
                ) {
                    onAddGroup(selectedDefaultGroupID)
                }
            } label: {
                Label("新增", systemImage: "plus")
            }
            Button {
                onOpenLocalTerminal()
            } label: {
                Label("Terminal", systemImage: "terminal")
            }
            .buttonStyle(HostLibraryTerminalButtonStyle())
            Button {
                onOpenSerial()
            } label: {
                Label("Serial", systemImage: "cable.connector")
            }
            .buttonStyle(.bordered)
        }
        .fixedSize(horizontal: true, vertical: false)
    }

    @ViewBuilder
    private var libraryBreadcrumb: some View {
        if selectedGroupAncestry.isEmpty {
            Text(pageTitle)
                .font(.title2.weight(.semibold))
        } else {
            HStack(spacing: 7) {
                Button("所有主機") {
                    selection = .all
                }
                .buttonStyle(.link)
                .font(.title2.weight(.semibold))
                .lineLimit(1)
                .help("回到所有主機")

                ForEach(Array(selectedGroupAncestry.enumerated()), id: \.element.id) { index, group in
                    Image(systemName: "chevron.right")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.tertiary)
                    if index == selectedGroupAncestry.count - 1 {
                        Text(group.name)
                            .font(.title2.weight(.semibold))
                            .lineLimit(1)
                    } else {
                        Button(group.name) {
                            selection = .group(group.id)
                        }
                        .buttonStyle(.link)
                        .font(.title2.weight(.semibold))
                        .lineLimit(1)
                        .help("回到 \(group.name)")
                    }
                }
            }
        }
    }

    private var libraryGrid: some View {
        ZStack(alignment: .topLeading) {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 26) {
                    if !visibleGroups.isEmpty {
                        cardSectionTitle("分類")
                        LazyVGrid(columns: gridColumns, spacing: 14) {
                            ForEach(visibleGroups) { group in
                                GroupCard(
                                    group: group,
                                    hostCount: memberCount(group),
                                    isSelected: selectedGroupCardID == group.id,
                                    onSelect: {
                                        selectedGroupCardID = group.id
                                        hostStore.selectedHostID = nil
                                        selectedRDP = nil
                                    },
                                    onOpen: {
                                        selection = .group(group.id)
                                    }
                                )
                                .contextMenu {
                                    Button("開啟分類") { selection = .group(group.id) }
                                    Button("新增子群組") { onAddGroup(group.id) }
                                    Button("編輯群組") { onRenameGroup(group) }
                                    Button("刪除群組", role: .destructive) { onDeleteGroup(group) }
                                }
                                .background {
                                    GeometryReader { proxy in
                                        Color.clear.preference(
                                            key: HostGroupCardFramePreferenceKey.self,
                                            value: [
                                                group.id: proxy.frame(
                                                    in: .named(HostLibraryDragCoordinateSpace.name)
                                                )
                                            ]
                                        )
                                    }
                                }
                                .hostGroupDropHighlight(targetedDropGroupID == group.id)
                            }
                        }
                    }

                    cardSectionTitle("主機")
                    if allFilteredHosts.isEmpty && desktops.isEmpty {
                        ContentUnavailableView {
                            Label(searchText.isEmpty ? filter.emptyTitle : "找不到主機", systemImage: "server.rack")
                        } description: {
                            Text(searchText.isEmpty ? "新增一台主機，或從其他分類移入。" : "請嘗試其他搜尋內容。")
                        } actions: {
                            if searchText.isEmpty {
                                Button("新增主機") { onAddHost(selectedDefaultGroupID, filter == .rdp) }
                            }
                        }
                        .frame(maxWidth: .infinity, minHeight: 260)
                    } else {
                        LazyVGrid(columns: gridColumns, spacing: 14) {
                            #if MYTERM_RDP_P4
                            ForEach(LibraryHostCard.merged(ssh: allFilteredHosts, rdp: desktops,
                                                           lastSSH: hostStore.lastSSHConnection,
                                                           history: desktopHistory.index)) { item in
                                switch item {
                                case .ssh(let host): sshCard(host)
                                case .rdp(let selection): desktopCard(selection)
                                }
                            }
                            #else
                            ForEach(allFilteredHosts) { host in sshCard(host) }
                            ForEach(desktops) { item in desktopCard(item) }
                            #endif
                        }
                    }
                }
                .padding(22)
            }

            HostLibraryDragMonitor(
                isEnabled: isActive,
                beginDrag: beginHostDrag,
                changeDrag: changeHostDrag,
                endDrag: endHostDrag,
                cancelDrag: resetHostDrag
            )
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            if let draggedHostID,
               let host = dragInfo(draggedHostID),
               let hostDragLocation {
                HostLibraryDragGhost(name: host.name, platform: host.platform, isRDP: host.rdp)
                    .position(hostDragLocation)
                    .allowsHitTesting(false)
            }
        }
        .coordinateSpace(name: HostLibraryDragCoordinateSpace.name)
        .onPreferenceChange(HostGroupCardFramePreferenceKey.self) { groupCardFrames = $0 }
        .onPreferenceChange(HostCardFramePreferenceKey.self) { hostCardFrames = $0 }
        .background(AppVisualTheme.contentBackground)
        .onChange(of: selection) { _, _ in
            selectedGroupCardID = nil
            resetHostDrag()
        }
    }

    private var gridColumns: [GridItem] {
        [GridItem(.adaptive(minimum: 245, maximum: 380), spacing: 14)]
    }

    private func cardSectionTitle(_ title: String) -> some View {
        Text(title).font(.headline)
    }

    private func sshCard(_ host: HostProfile) -> some View {
        HostCard(host: host, isSelected: hostStore.selectedHostID == host.id) {
            selectedRDP = nil
            hostStore.selectedHostID = host.id
        } onConnect: {
            onConnectHost(host)
        }
        .contextMenu {
            Button("連線", systemImage: "terminal") { onConnectHost(host) }
            Button("使用其他帳號連線", systemImage: "person.crop.circle") { onConnectOtherAccount(host) }
            Button("開啟 SFTP", systemImage: "folder") { onOpenSFTP(host) }
            Divider()
            Button("編輯", systemImage: "pencil") { onEditHost(host) }
            Button("刪除", systemImage: "trash", role: .destructive) { onDeleteHost(host) }
        }
        .background {
            GeometryReader { proxy in
                Color.clear.preference(
                    key: HostCardFramePreferenceKey.self,
                    value: [
                        LibraryConnectionID.ssh(host.id): proxy.frame(
                            in: .named(HostLibraryDragCoordinateSpace.name)
                        )
                    ]
                )
            }
        }
    }

    private func desktopCard(_ item: RDPSelection) -> some View {
        let profile = item.profile
        let conflict = rdp.conflicts.contains { $0.id == item.id }
        let waiting = profile.groupID.map { hostStore.group(id: $0) == nil } ?? false
        #if MYTERM_RDP_P4
        let phase = desktopsInUse.phase(item)
        let state = conflict ? "衝突" : phase?.label ?? (waiting ? "待分類" : nil)
        #else
        let state = conflict ? "衝突" : waiting ? "待分類" : nil
        #endif
        let connect = {
            if conflict { reviewing = true } else { onOpenRDP(item) }
        }
        return RDPHostCard(profile: profile, isSelected: selectedRDP == item.id,
                           warning: state,
                           select: {
                               hostStore.selectedHostID = nil
                               selectedRDP = item.id
                           }, connect: connect)
            .contextMenu {
                if conflict {
                    Button("檢視同步衝突") { reviewing = true }
                } else {
                    #if MYTERM_RDP_P4
                    if RDPDesktopEngine.supported {
                        Button(phase == nil ? "以 MyTerm 開啟" : "顯示遠端桌面", systemImage: "macwindow") {
                            rdpFlow.openDesktop(item, store: rdp)
                        }
                        if let phase {
                            Button(phase == .online ? "中斷連線" : "取消連線", systemImage: "xmark.circle") {
                                desktopsInUse.close(item)
                            }
                        }
                    }
                    Button("以 Windows App 開啟", systemImage: "desktopcomputer") {
                        rdpFlow.openWindows(item, store: rdp)
                    }
                    #else
                    Button("以 Windows App 開啟", systemImage: "desktopcomputer", action: connect)
                    #endif
                    Divider()
                    Button("編輯", systemImage: "pencil") { editingRDP = item }
                    Button("刪除", systemImage: "trash", role: .destructive) { deletingRDP = item }
                }
            }
            .background {
                GeometryReader { proxy in
                    Color.clear.preference(key: HostCardFramePreferenceKey.self, value: [
                        LibraryConnectionID.rdp(item): proxy.frame(in: .named(HostLibraryDragCoordinateSpace.name))
                    ])
                }
            }
    }

    private func dragInfo(_ id: LibraryConnectionID) -> (name: String, group: UUID?, path: String, platform: HostPlatform?, rdp: Bool)? {
        switch id {
        case .ssh(let key):
            guard let p = hostStore.profile(id: key) else { return nil }
            return (p.displayName, p.groupID, hostStore.groupName(for: p), p.detectedPlatform, false)
        case .rdp(let item):
            guard (try? rdp.current(item)) != nil else { return nil }
            return (item.profile.displayName, item.profile.groupID, groupPath(item.profile), nil, true)
        }
    }

    private func prepareHostMove(hostID: LibraryConnectionID, to targetGroupID: HostGroup.ID) {
        guard let host = dragInfo(hostID), host.group != targetGroupID else { return }
        guard hostStore.group(id: targetGroupID) != nil else {
            hostStore.lastError = HostGroupMoveError.missingGroup.localizedDescription
            return
        }

        pendingHostMove = HostGroupMoveRequest(
            hostID: hostID,
            hostName: host.name,
            sourceGroupName: host.path,
            targetGroupID: targetGroupID,
            targetGroupName: hostStore.groupPath(for: targetGroupID)
        )
    }

    private func beginHostDrag(at point: CGPoint) -> LibraryConnectionID? {
        guard HostLibraryDragActivationPolicy.canBegin(
            isHostLibraryVisible: isActive,
            isAllHostsSelection: selection == .all,
            hasPendingMove: pendingHostMove != nil
        ) else { return nil }
        return hostCardFrames.first { $0.value.contains(point) }?.key
    }

    private func changeHostDrag(hostID: LibraryConnectionID, location: CGPoint) {
        guard selection == .all, dragInfo(hostID) != nil else {
            resetHostDrag()
            return
        }
        draggedHostID = hostID
        hostDragLocation = location
        targetedDropGroupID = targetGroup(at: location, for: hostID)
    }

    private func endHostDrag(hostID: LibraryConnectionID, location: CGPoint) {
        let targetGroupID = targetGroup(at: location, for: hostID)
        resetHostDrag()
        guard let targetGroupID else { return }
        prepareHostMove(hostID: hostID, to: targetGroupID)
    }

    private func targetGroup(at point: CGPoint, for hostID: LibraryConnectionID) -> HostGroup.ID? {
        guard let info = dragInfo(hostID) else { return nil }
        let sourceGroupID = info.group
        return HostGroupDropHitTesting.groupID(
            at: point,
            groupFrames: groupCardFrames,
            excluding: sourceGroupID
        )
    }

    private func resetHostDrag() {
        draggedHostID = nil
        hostDragLocation = nil
        targetedDropGroupID = nil
    }

    private func confirmPendingHostMove() {
        guard let request = pendingHostMove else { return }
        pendingHostMove = nil
        do {
            switch request.hostID {
            case .ssh(let id):
                try hostStore.moveHost(id: id, to: request.targetGroupID)
            case .rdp(let item):
                guard let id = request.targetGroupID, hostStore.group(id: id) != nil else { throw GroupStoreError.missingGroup }
                var profile = item.profile
                profile.groupID = id
                try rdp.save(profile, replacing: item, generation: item.generation)
            }
        } catch {
            hostStore.lastError = error.localizedDescription
        }
    }
}

/// Draw both foreground and background explicitly: the native prominent style
/// can lose its rendering when this host window becomes inactive.
private struct HostLibraryTerminalButtonStyle: ButtonStyle {
    @Environment(\.controlActiveState) private var controlActiveState
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        let emphasized = isEnabled && controlActiveState != .inactive
        return configuration.label
            .padding(.horizontal, 10)
            .padding(.vertical, 3)
            .foregroundStyle(isEnabled
                ? (emphasized ? AppVisualTheme.onAccent : AppVisualTheme.primaryText)
                : AppVisualTheme.secondaryText)
            .background {
                RoundedRectangle(cornerRadius: 5)
                    .fill(emphasized ? AppVisualTheme.accent : AppVisualTheme.subtleSurface)
                    .opacity(configuration.isPressed && isEnabled ? 0.78 : 1)
            }
            .overlay {
                RoundedRectangle(cornerRadius: 5)
                    .strokeBorder(emphasized ? Color.clear : AppVisualTheme.separator, lineWidth: 1)
            }
            .contentShape(.rect(cornerRadius: 5))
    }
}

private struct GroupCard: View {
    let group: HostGroup
    let hostCount: Int
    let isSelected: Bool
    let onSelect: () -> Void
    let onOpen: () -> Void
    @State private var isHovered = false

    var body: some View {
        Button(action: onSelect) {
            HStack(spacing: 14) {
                Image(systemName: "folder.fill")
                    .font(.title2)
                    .foregroundStyle(.tint)
                    .frame(width: 42, height: 42)
                    .background(AppVisualTheme.selectedSurface, in: .rect(cornerRadius: 9))
                VStack(alignment: .leading, spacing: 3) {
                    Text(group.name).font(.headline).lineLimit(1)
                    Text("\(hostCount) 台主機").font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Image(systemName: "chevron.right").font(.caption).foregroundStyle(.tertiary)
            }
            .padding(14)
            .frame(maxWidth: .infinity, minHeight: 76)
            .background(cardBackground(isSelected: isSelected, isHovered: isHovered))
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .simultaneousGesture(TapGesture(count: 2).onEnded(onOpen))
        .onHover { isHovered = $0 }
        .accessibilityAction(named: "開啟分類", onOpen)
    }
}

private struct HostCardText: View {
    let name: String
    let detail: String
    let service: HostEditorDraft.Service
    let status: String?

    var body: some View {
        ViewThatFits(in: .horizontal) {
            if let status {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        title.fixedSize(horizontal: true, vertical: false)
                        Spacer(minLength: 0)
                        state(status)
                        badge
                    }
                    subtitle
                }
            }
            VStack(alignment: .leading, spacing: 3) {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    title
                    Spacer(minLength: 0)
                    badge
                }
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    subtitle
                    if let status {
                        Spacer(minLength: 0)
                        state(status)
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var title: some View {
        Text(name).font(.headline).lineLimit(1)
    }

    private var subtitle: some View {
        Text(detail).font(.caption).foregroundStyle(.secondary)
            .lineLimit(1).truncationMode(.middle)
    }

    private var badge: some View {
        Text(service.rawValue).font(.caption2.bold())
            .foregroundStyle(service == .rdp ? AppVisualTheme.accent : Color.secondary)
            .fixedSize()
    }

    private func state(_ label: String) -> some View {
        Text(label).font(.caption2).foregroundStyle(label == "已連線" ? Color.green : Color.orange)
            .fixedSize()
    }
}

private struct HostCard: View {
    let host: HostProfile
    let isSelected: Bool
    let onSelect: () -> Void
    let onConnect: () -> Void
    @State private var isHovered = false

    var body: some View {
        Button(action: onSelect) {
            HStack(spacing: 14) {
                HostPlatformBadge(platform: host.detectedPlatform, isSelected: isSelected)
                HostCardText(name: host.displayName,
                             detail: host.username.isEmpty ? host.hostname : "\(host.username)@\(host.hostname)",
                             service: .ssh, status: nil)
            }
            .padding(14)
            .frame(maxWidth: .infinity, minHeight: 76)
            .background(cardBackground(isSelected: isSelected, isHovered: isHovered))
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .simultaneousGesture(TapGesture(count: 2).onEnded(onConnect))
        .onHover { isHovered = $0 }
        .accessibilityAction(named: "連線", onConnect)
    }
}

private func cardBackground(isSelected: Bool, isHovered: Bool) -> some View {
    RoundedRectangle(cornerRadius: 11)
        .fill(
            isSelected
                ? AppVisualTheme.selectedSurface
                : isHovered
                    ? AppVisualTheme.hoverSurface
                    : AppVisualTheme.raisedSurface
        )
        .overlay {
            RoundedRectangle(cornerRadius: 11)
                .stroke(
                    isSelected
                        ? AppVisualTheme.accent
                        : isHovered ? AppVisualTheme.accent.opacity(0.48) : AppVisualTheme.inactiveOutline,
                    lineWidth: isSelected ? 2 : 1
                )
        }
        .animation(.easeOut(duration: 0.12), value: isHovered)
}

private extension View {
    func hostGroupDropHighlight(_ isTargeted: Bool) -> some View {
        scaleEffect(isTargeted ? 1.008 : 1)
            .overlay {
                RoundedRectangle(cornerRadius: 9)
                    .fill(AppVisualTheme.selectedSurface.opacity(isTargeted ? 0.82 : 0))
                    .overlay {
                        RoundedRectangle(cornerRadius: 9)
                            .stroke(
                                AppVisualTheme.accent.opacity(isTargeted ? 0.68 : 0),
                                lineWidth: 1.5
                            )
                    }
                    .allowsHitTesting(false)
            }
            .overlay(alignment: .bottomTrailing) {
                if isTargeted {
                    Label("放到此分類", systemImage: "tray.and.arrow.down.fill")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.primary)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 5)
                        .background(AppVisualTheme.raisedSurface, in: .capsule)
                        .overlay {
                            Capsule()
                                .stroke(AppVisualTheme.separator, lineWidth: 1)
                        }
                        .padding(8)
                        .allowsHitTesting(false)
                }
            }
            .animation(.easeOut(duration: 0.12), value: isTargeted)
    }
}

private struct HostLibraryDragGhost: View {
    let name: String
    let platform: HostPlatform?
    let isRDP: Bool

    var body: some View {
        HStack(spacing: 8) {
            if isRDP { Image(systemName: "desktopcomputer") }
            else { HostPlatformBadge(platform: platform, size: 26, isSelected: false) }
            Text(name)
                .font(.callout.weight(.semibold))
                .lineLimit(1)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(AppVisualTheme.raisedSurface, in: .rect(cornerRadius: 9))
        .overlay {
            RoundedRectangle(cornerRadius: 9)
                .stroke(AppVisualTheme.separator, lineWidth: 1)
        }
        .shadow(color: .black.opacity(0.16), radius: 8, y: 3)
    }
}

private struct RDPHostCard: View {
    let profile: RDPProfile
    let isSelected: Bool
    let warning: String?
    let select: () -> Void
    let connect: () -> Void
    @State private var hovered = false

    var body: some View {
        Button(action: select) {
            HStack(spacing: 14) {
                Image(systemName: "desktopcomputer").font(.title2).foregroundStyle(AppVisualTheme.accent)
                    .frame(width: 42, height: 42)
                    .background(AppVisualTheme.accent.opacity(0.10), in: RoundedRectangle(cornerRadius: 10))
                HostCardText(name: profile.displayName, detail: profile.detail, service: .rdp, status: warning)
            }
            .padding(14).frame(maxWidth: .infinity, minHeight: 76)
            .background(cardBackground(isSelected: isSelected, isHovered: hovered))
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .help(profile.detail)
        .onHover { hovered = $0 }
        .simultaneousGesture(TapGesture(count: 2).onEnded(connect))
        #if MYTERM_RDP_P4
        .accessibilityAction(named: "開啟遠端桌面", connect)
        #else
        .accessibilityAction(named: "以 Windows App 開啟", connect)
        #endif
    }
}
