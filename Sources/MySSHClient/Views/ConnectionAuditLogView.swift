import SwiftUI

struct ConnectionAuditLogView: View {
    let onReturnToHosts: () -> Void

    @EnvironmentObject private var store: ConnectionAuditStore
    @EnvironmentObject private var syncCoordinator: AutomaticSyncCoordinator
    @EnvironmentObject private var auditSync: AutomaticConnectionAuditSyncStore
    #if MYTERM_RDP_P4
    @EnvironmentObject private var desktops: RDPProfileStore
    @EnvironmentObject private var history: RDPDesktopHistoryStore
    #endif
    @State private var searchText = ""
    @State private var filter: ConnectionAuditFilter = .all

    #if MYTERM_RDP_P4
    private var logsStatus: String { syncCoordinator.logsMessage }
    private var logsSuccess: Date? { syncCoordinator.lastLogsSuccess }
    private var logsError: Bool { syncCoordinator.logsHaveError }
    #else
    private var logsStatus: String { "Logs：\(auditSync.status.message)" }
    private var logsSuccess: Date? { auditSync.lastSuccessfulSyncAt }
    private var logsError: Bool { auditSync.status.isError }
    #endif

    var body: some View {
        VStack(spacing: 0) {
            toolbar
            Divider()
            if syncCoordinator.isEnabled {
                HStack {
                    Text(logsStatus)
                    Spacer()
                    if let date = logsSuccess {
                        Text("最後成功：\(date.formatted(date: .abbreviated, time: .standard))")
                    }
                }
                .font(.caption)
                .foregroundStyle(logsError ? .orange : .secondary)
                .padding(.horizontal, 24)
                .padding(.vertical, 6)
            }
            if let error = store.lastError {
                errorBanner(error)
            }
            #if MYTERM_RDP_P4
            if let error = history.error { errorBanner(error) }
            #endif
            if filteredRecords.isEmpty {
                emptyState
            } else {
                recordList
            }
        }
        .background(AppVisualTheme.contentBackground)
        .onAppear { syncCoordinator.request(.logsOpened) }
    }

    private var recordSummary: String {
        #if MYTERM_RDP_P4
        "SSH \(store.records.count) · RDP \(history.index.records.count)"
        #else
        "\(store.records.count) 筆互動式 SSH 連線記錄 · 保留 30 天"
        #endif
    }

    private var toolbar: some View {
        HStack(spacing: 14) {
            Button("返回主機", systemImage: "arrow.left", action: onReturnToHosts)
                .buttonStyle(.bordered)
                .fixedSize()
            VStack(alignment: .leading, spacing: 2) {
                Text("Logs")
                    .font(.title2.bold())
                Text(recordSummary)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            TextField("搜尋連線紀錄", text: $searchText)
                .textFieldStyle(.roundedBorder)
                .frame(width: 300)
            Picker("結果", selection: $filter) {
                ForEach(ConnectionAuditFilter.allCases) { option in
                    Text(option.title).tag(option)
                }
            }
            .pickerStyle(.menu)
            .frame(width: 145)
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 16)
        .background(AppVisualTheme.raisedSurface)
    }

    private var recordList: some View {
        GeometryReader { proxy in
            let layout = ConnectionAuditColumnLayout(containerWidth: proxy.size.width)

            VStack(spacing: 0) {
                HStack(spacing: layout.spacing) {
                    Text("時間")
                        .frame(width: layout.timeWidth, alignment: .leading)
                    Text("主機與連線")
                        .frame(width: layout.hostWidth, alignment: .leading)
                    Text("來源裝置")
                        .frame(width: layout.deviceWidth, alignment: .leading)
                    Text("結果")
                        .frame(width: layout.resultWidth, alignment: .leading)
                    Spacer(minLength: 0)
                }
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 24)
                .padding(.vertical, 10)
                .background(AppVisualTheme.subtleSurface)

                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(filteredRecords) { record in
                            #if MYTERM_RDP_P4
                            switch record {
                            case .ssh(let ssh):
                                ConnectionAuditRow(record: ssh, layout: layout)
                            case .desktop(let item, let name):
                                DesktopAuditRow(record: item, name: name, layout: layout)
                            }
                            #else
                            ConnectionAuditRow(record: record, layout: layout)
                            #endif
                            Divider().padding(.leading, 24)
                        }
                    }
                }
            }
        }
    }

    private var emptyState: some View {
        ContentUnavailableView {
            Label(
                searchText.isEmpty && filter == .all ? "尚無連線記錄" : "找不到符合的記錄",
                systemImage: "clock.arrow.circlepath"
            )
        } description: {
            #if MYTERM_RDP_P4
            if !searchText.isEmpty || filter != .all { Text("請調整搜尋文字或結果篩選。") }
            #else
            Text(
                searchText.isEmpty && filter == .all
                    ? "從這個版本開始，由主機庫開啟的互動式 SSH 連線會記錄於此；不會保存命令或終端輸出。"
                    : "請調整搜尋文字或結果篩選。"
            )
            #endif
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func errorBanner(_ message: String) -> some View {
        Label(message, systemImage: "exclamationmark.triangle.fill")
            .font(.callout)
            .foregroundStyle(.orange)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 24)
            .padding(.vertical, 10)
            .background(Color.orange.opacity(0.08))
    }

    #if MYTERM_RDP_P4
    private var filteredRecords: [LocalConnectionItem] {
        LocalConnectionItem.timeline(ssh: store.records, desktop: history.index.records,
                                     profiles: desktops.selections, search: searchText,
                                     includeSSH: filter.matches, includeDesktop: filter.matchesDesktop)
    }
    #else
    private var filteredRecords: [ConnectionAuditRecord] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        return store.records.filter { record in
            filter.matches(record.status) && (query.isEmpty || searchableText(for: record)
                .localizedCaseInsensitiveContains(query))
        }
    }

    private func searchableText(for record: ConnectionAuditRecord) -> String {
        "\(record.hostName) \(record.username) \(record.hostname) \(record.port) \(record.sourceDeviceName ?? "")"
    }
    #endif
}

#if MYTERM_RDP_P4
private struct DesktopAuditRow: View {
    let record: RDPDesktopRecord
    let name: String
    let layout: ConnectionAuditColumnLayout

    var body: some View {
        HStack(spacing: layout.spacing) {
            VStack(alignment: .leading, spacing: 4) {
                Text(record.startedAt.formatted(.dateTime.year().month(.abbreviated).day()
                    .locale(Locale(identifier: "zh_Hant_TW"))))
                    .font(.body.weight(.medium))
                Text(timeRange)
                    .font(.callout.monospacedDigit()).foregroundStyle(.secondary)
                if record.state == .connected {
                    TimelineView(.periodic(from: .now, by: 1)) { context in duration(at: context.date) }
                } else {
                    duration(at: record.endedAt ?? record.startedAt)
                }
            }
            .frame(width: layout.timeWidth, alignment: .leading)

            HStack(spacing: 12) {
                Image(systemName: "desktopcomputer").font(.system(size: 18, weight: .medium))
                    .foregroundStyle(AppVisualTheme.accent).frame(width: 42, height: 42)
                    .background(AppVisualTheme.subtleSurface, in: .rect(cornerRadius: 9))
                VStack(alignment: .leading, spacing: 4) {
                    Text(name).font(.body.weight(.semibold)).lineLimit(1)
                    Text("RDP").font(.callout).foregroundStyle(.secondary)
                }
            }
            .frame(width: layout.hostWidth, alignment: .leading)

            HStack(spacing: 8) {
                Image(systemName: (record.source?.kind ?? .unknown).symbol)
                    .frame(width: 18)
                Text(record.source?.name ?? "舊版未記錄").lineLimit(1)
            }
            .font(.callout.weight(.medium))
            .frame(width: layout.deviceWidth, alignment: .leading)
            .help(record.source?.name ?? "舊版未記錄")
            VStack(alignment: .leading, spacing: 4) {
                Label(record.state.title, systemImage: symbol)
                    .font(.callout.weight(.semibold)).foregroundStyle(color)
                if let reason = record.reason {
                    Text(reason.title).font(.caption).foregroundStyle(.secondary).lineLimit(2)
                }
            }
            .frame(width: layout.resultWidth, alignment: .leading)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 24).padding(.vertical, 14)
        .background(AppVisualTheme.raisedSurface).contentShape(.rect)
        .accessibilityElement(children: .combine)
    }

    private var timeRange: String {
        let format = Date.FormatStyle.dateTime.hour().minute().second().locale(Locale(identifier: "zh_Hant_TW"))
        let end = record.endedAt?.formatted(format) ?? (record.state.ongoing ? "現在" : "—")
        return record.startedAt.formatted(format) + "－" + end
    }
    private func duration(at time: Date) -> some View {
        let text = record.duration(at: time).map { interval in
            let seconds = Int(min(interval, Double(Int32.max)))
            return String(format: "已登入 %d:%02d:%02d", seconds / 3600, (seconds / 60) % 60, seconds % 60)
        }
        return Text(text ?? "持續時間 —").font(.caption.monospacedDigit()).foregroundStyle(.tertiary)
    }
    private var symbol: String {
        switch record.state {
        case .connecting: "ellipsis.circle.fill"
        case .connected: "circle.fill"
        case .waiting, .unconfirmed: "questionmark.circle.fill"
        case .completed: "checkmark.circle.fill"
        case .failed: "xmark.circle.fill"
        case .cancelled: "minus.circle.fill"
        case .interrupted: "exclamationmark.circle.fill"
        }
    }
    private var color: Color {
        switch record.state {
        case .connecting, .waiting, .unconfirmed, .interrupted: .orange
        case .connected, .completed: .green
        case .failed: .red
        case .cancelled: .secondary
        }
    }
}
#endif

private struct ConnectionAuditRow: View {
    let record: ConnectionAuditRecord
    let layout: ConnectionAuditColumnLayout

    var body: some View {
        Group {
            if record.status.isOngoing {
                TimelineView(.periodic(from: .now, by: 1)) { context in
                    content(now: context.date)
                }
            } else {
                content(now: record.endedAt ?? record.startedAt)
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel(accessibilityDescription)
    }

    private func content(now: Date) -> some View {
        HStack(spacing: layout.spacing) {
            VStack(alignment: .leading, spacing: 4) {
                Text(record.startedAt.formatted(
                    .dateTime.year().month(.abbreviated).day()
                        .locale(Locale(identifier: "zh_Hant_TW"))
                ))
                .font(.body.weight(.medium))
                Text(timeRange)
                    .font(.callout.monospacedDigit())
                    .foregroundStyle(.secondary)
                Text(durationText(now: now))
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.tertiary)
            }
            .frame(width: layout.timeWidth, alignment: .leading)

            HStack(spacing: 12) {
                platformBadge
                VStack(alignment: .leading, spacing: 4) {
                    Text(record.hostName)
                        .font(.body.weight(.semibold))
                        .lineLimit(1)
                    Text("SSH · \(record.username)@\(record.hostname):\(record.port)")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .textSelection(.enabled)
                }
            }
            .frame(width: layout.hostWidth, alignment: .leading)

            HStack(spacing: 8) {
                Image(systemName: (record.sourceDeviceKind ?? .unknown).symbol)
                    .frame(width: 18)
                Text(record.sourceDeviceName ?? "舊版未記錄")
                    .lineLimit(1)
            }
            .font(.callout.weight(.medium))
            .frame(width: layout.deviceWidth, alignment: .leading)
            .help(record.sourceDeviceName ?? "舊版未記錄")

            VStack(alignment: .leading, spacing: 4) {
                Label(statusTitle, systemImage: statusIcon)
                    .font(.callout.weight(.semibold))
                    .foregroundStyle(statusColor)
                if let detail = resultDetail {
                    Text(detail)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
            }
            .frame(width: layout.resultWidth, alignment: .leading)

            Spacer(minLength: 0)
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 14)
        .background(AppVisualTheme.raisedSurface)
        .contentShape(.rect)
    }

    @ViewBuilder
    private var platformBadge: some View {
        if let platform = record.platform {
            HostPlatformBadge(platform: platform, size: 42)
        } else {
            Image(systemName: "network")
                .font(.system(size: 18, weight: .medium))
                .foregroundStyle(.secondary)
                .frame(width: 42, height: 42)
                .background(AppVisualTheme.subtleSurface, in: .rect(cornerRadius: 9))
        }
    }

    private var timeRange: String {
        let start = shortTime(record.startedAt)
        if record.status.isOngoing { return "\(start)－現在" }
        guard let endedAt = record.endedAt else { return "\(start)－—" }
        return "\(start)－\(shortTime(endedAt))"
    }

    private func shortTime(_ date: Date) -> String {
        date.formatted(
            .dateTime.hour().minute().second()
                .locale(Locale(identifier: "zh_Hant_TW"))
        )
    }

    private func durationText(now: Date) -> String {
        guard record.status != .interrupted else { return "持續時間 —" }
        let end = record.endedAt ?? now
        let seconds = max(Int(end.timeIntervalSince(record.startedAt)), 0)
        let hours = seconds / 3_600
        let minutes = (seconds % 3_600) / 60
        let remainingSeconds = seconds % 60
        if hours > 0 { return String(format: "持續 %d:%02d:%02d", hours, minutes, remainingSeconds) }
        return String(format: "持續 %d:%02d", minutes, remainingSeconds)
    }

    private var statusTitle: String {
        switch record.status {
        case .connecting: "連線中"
        case .connected: "已連線"
        case .completed: "已完成"
        case .failed: "連線失敗"
        case .cancelled: "已取消"
        case .interrupted: "未完整結束"
        }
    }

    private var statusIcon: String {
        switch record.status {
        case .connecting: "ellipsis.circle.fill"
        case .connected: "circle.fill"
        case .completed: "checkmark.circle.fill"
        case .failed: "xmark.circle.fill"
        case .cancelled: "minus.circle.fill"
        case .interrupted: "exclamationmark.circle.fill"
        }
    }

    private var statusColor: Color {
        switch record.status {
        case .connecting: .orange
        case .connected, .completed: .green
        case .failed: .red
        case .cancelled: .secondary
        case .interrupted: .orange
        }
    }

    private var resultDetail: String? {
        switch record.status {
        case .failed: record.failureTitle ?? "SSH 連線未完成"
        case .interrupted: "前次 App 未正常收尾"
        case .connected: "工作階段進行中"
        default: nil
        }
    }

    private var accessibilityDescription: String {
        "\(record.hostName)，SSH \(record.username) at \(record.hostname) port \(record.port)，來源裝置 \(record.sourceDeviceName ?? "未知")，\(statusTitle)，開始時間 \(record.startedAt.formatted())"
    }
}

private struct ConnectionAuditColumnLayout {
    let timeWidth: CGFloat
    let hostWidth: CGFloat
    let deviceWidth: CGFloat
    let resultWidth: CGFloat
    let spacing: CGFloat = 14

    init(containerWidth: CGFloat) {
        let horizontalPadding: CGFloat = 48
        let totalSpacing = spacing * 3
        let availableWidth = max(containerWidth - horizontalPadding - totalSpacing, 0)
        let minimumTotalWidth: CGFloat = 750
        let maximumTotalWidth: CGFloat = 1_370
        let progress = min(max(
            (availableWidth - minimumTotalWidth) / (maximumTotalWidth - minimumTotalWidth),
            0
        ), 1)
        let compression = min(max(availableWidth / minimumTotalWidth, 0.72), 1)

        func width(minimum: CGFloat, maximum: CGFloat) -> CGFloat {
            let responsiveWidth = minimum + ((maximum - minimum) * progress)
            return progress == 0 ? minimum * compression : responsiveWidth
        }

        timeWidth = width(minimum: 180, maximum: 210)
        hostWidth = width(minimum: 230, maximum: 520)
        deviceWidth = width(minimum: 200, maximum: 460)
        resultWidth = width(minimum: 140, maximum: 180)
    }
}

private enum ConnectionAuditFilter: String, CaseIterable, Identifiable {
    case all
    case completed
    case failed
    case ongoing
    #if MYTERM_RDP_P4
    case unconfirmed

    func matchesDesktop(_ state: RDPDesktopRecord.State) -> Bool {
        switch self {
        case .all: true
        case .ongoing: state.ongoing
        case .completed: state == .completed
        case .failed: state == .failed || state == .cancelled || state == .interrupted
        case .unconfirmed: state == .waiting || state == .unconfirmed
        }
    }
    #endif

    var id: Self { self }

    var title: String {
        switch self {
        case .all: "全部結果"
        case .completed: "成功／已完成"
        case .failed: "失敗／取消"
        case .ongoing: "進行中"
        #if MYTERM_RDP_P4
        case .unconfirmed: "登入未確認"
        #endif
        }
    }

    func matches(_ status: ConnectionAuditStatus) -> Bool {
        switch self {
        case .all: true
        case .completed: status == .completed
        case .failed: status == .failed || status == .cancelled || status == .interrupted
        case .ongoing: status.isOngoing
        #if MYTERM_RDP_P4
        case .unconfirmed: false
        #endif
        }
    }
}
