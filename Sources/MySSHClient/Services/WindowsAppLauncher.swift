import AppKit
import Security

struct WindowsAppClient: Equatable, Sendable {
    static let identifier = "com.microsoft.rdc.macos"
    let url: URL
    let version: String
    let build: String
    let signature: Data

    /// Bundle names and the default handler are not evidence of identity.
    static func verified(at path: URL) throws -> Self {
        let url = path.resolvingSymlinksInPath().standardizedFileURL
        let flags = SecCSFlags(rawValue: 0)
        var code: SecStaticCode?
        var rule: SecRequirement?
        var details: CFDictionary?
        let requirement = """
        anchor apple generic and identifier "com.microsoft.rdc.macos" and
        (certificate leaf[field.1.2.840.113635.100.6.1.9] exists or
        (certificate 1[field.1.2.840.113635.100.6.2.6] exists and
         certificate leaf[field.1.2.840.113635.100.6.1.13] exists and
         certificate leaf[subject.OU] = "UBF8T346G9"))
        """
        guard url.isFileURL, url.pathExtension.lowercased() == "app",
              SecStaticCodeCreateWithPath(url as CFURL, flags, &code) == errSecSuccess, let code,
              SecRequirementCreateWithString(requirement as CFString, flags, &rule) == errSecSuccess, let rule,
              SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSStrictValidate), rule) == errSecSuccess,
              SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &details) == errSecSuccess,
              let info = details as? [String: Any],
              info[kSecCodeInfoTeamIdentifier as String] as? String == "UBF8T346G9",
              let digest = info[kSecCodeInfoUnique as String] as? Data, !digest.isEmpty,
              let plist = info[kSecCodeInfoPList as String] as? [String: Any],
              plist["CFBundleIdentifier"] as? String == identifier,
              let version = plist["CFBundleShortVersionString"] as? String,
              let build = plist["CFBundleVersion"] as? String,
              let types = plist["CFBundleDocumentTypes"] as? [[String: Any]],
              types.contains(where: { type in
                  (type["CFBundleTypeExtensions"] as? [String])?.contains(where: { $0.lowercased() == "rdp" }) == true
              })
        else { throw RDPHandoffError.untrusted }
        return Self(url: url, version: version, build: build, signature: digest)
    }

    @MainActor
    static func discover() async -> [Self] {
        let urls = NSWorkspace.shared.urlsForApplications(withBundleIdentifier: identifier)
            + NSRunningApplication.runningApplications(withBundleIdentifier: identifier).compactMap(\.bundleURL)
        let paths = Set(urls.map { $0.resolvingSymlinksInPath().standardizedFileURL })
        return await Task.detached(priority: .userInitiated) {
            paths.compactMap { try? verified(at: $0) }.sorted { $0.url.path < $1.url.path }
        }.value
    }
}

enum RDPHandoffError: LocalizedError {
    case untrusted, changed, busy, document, openFailed, cleanup
    var errorDescription: String? {
        switch self {
        case .untrusted: "找不到通過簽章及格式核對的 Microsoft Windows App。"
        case .changed: "Windows App 版本或執行位置已變更，請重新檢查。"
        case .busy: "正在處理連線，請稍候。"
        case .document: "無法安全建立暫存連線檔，未開啟連線。"
        case .openFailed: "無法交給 Windows App。請確認程式可用後重試。"
        case .cleanup: "無法清理暫存連線檔，請檢查本機資料夾權限後重新啟動 MyTerm。"
        }
    }
}

@MainActor
protocol RDPLauncher {
    func open(_ request: RDPConnectionRequest, using client: WindowsAppClient,
              validate: @MainActor () throws -> Void) async throws
}

@MainActor
final class WindowsAppLauncher: RDPLauncher {
    private let files = RDPHandoffFiles()
    private var pending = Set<URL>()
    private var opening = false
    private var lastSent: (RDPConnectionRequest, ContinuousClock.Instant)?
    var cleanupFailed: (() -> Void)?

    init() {
        files.sweep()
        // Cover a previous process that exited less than one lease ago.
        Task { [files] in
            try? await Task.sleep(for: .seconds(RDPHandoffFiles.lifetime + 2))
            files.sweep()
        }
    }

    func open(_ request: RDPConnectionRequest, using client: WindowsAppClient,
              validate: @MainActor () throws -> Void) async throws {
        guard !opening else { throw RDPHandoffError.busy }
        if let lastSent, lastSent.0 == request, lastSent.1.duration(to: .now) < .seconds(2) {
            throw RDPHandoffError.busy
        }
        opening = true
        defer { opening = false }

        let verified = try await Task.detached(priority: .userInitiated) {
            try WindowsAppClient.verified(at: client.url)
        }.value
        try Task.checkCancellation()
        let active = NSRunningApplication.runningApplications(withBundleIdentifier: WindowsAppClient.identifier)
        guard verified == client, active.allSatisfy({
            $0.bundleURL?.resolvingSymlinksInPath().standardizedFileURL == client.url
        }) else { throw RDPHandoffError.changed }

        try validate()
        guard let file = try? files.create(request) else { throw RDPHandoffError.document }
        pending.insert(file)
        // Start expiration even if the other process never finishes opening.
        Task { [weak self, files] in
            try? await Task.sleep(for: .seconds(RDPHandoffFiles.lifetime))
            if let self { self.discard(file) }
            else { files.remove(file) }
        }
        let configuration = NSWorkspace.OpenConfiguration()
        configuration.addsToRecentItems = false
        configuration.createsNewApplicationInstance = false
        configuration.activates = true
        let result = await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
            NSWorkspace.shared.open([file], withApplicationAt: client.url, configuration: configuration) { app, error in
                let ok = error == nil && app?.bundleIdentifier == WindowsAppClient.identifier
                    && app?.bundleURL?.resolvingSymlinksInPath().standardizedFileURL == client.url
                continuation.resume(returning: ok)
            }
        }
        guard result else {
            guard discard(file) else { throw RDPHandoffError.cleanup }
            throw RDPHandoffError.openFailed
        }
        let sentAt = ContinuousClock.now
        lastSent = (request, sentAt)
        Task { [weak self] in
            try? await Task.sleep(for: .seconds(2))
            if self?.lastSent?.1 == sentAt { self?.lastSent = nil }
        }
    }

    @discardableResult
    private func discard(_ file: URL) -> Bool {
        guard pending.contains(file) else { return true }
        guard files.remove(file) else { cleanupFailed?(); return false }
        pending.remove(file)
        return true
    }

    func finish() {
        for file in Array(pending) { discard(file) }
        lastSent = nil
    }
}
