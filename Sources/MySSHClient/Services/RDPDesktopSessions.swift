#if MYTERM_RDP_P4
import AppKit
import Combine

enum RDPDesktopPreferences {
    static let native = "rdp.useMyTerm.v1"
    static let acceleration = "rdp.metal.v1"
    static let dynamicResolution = "rdp.dynamicResolution.v1"
    static let willOpen = Notification.Name("MyTerm.Dev.RDPWillOpen")
    static var useNative: Bool {
        RDPDesktopEngine.supported && UserDefaults.standard.bool(forKey: native)
    }
    static var useGPU: Bool {
        UserDefaults.standard.object(forKey: acceleration) as? Bool ?? true
    }
}

protocol RDPDesktopWorker: AnyObject, Sendable {
    func run(_ request: RDPConnectionRequest, gpu: Bool, token: UUID,
             current: () -> Bool, receive: (RDPDesktopSignal) -> Bool) throws
    func stop()
    @MainActor func bringForward()
}
extension RDPDesktopProcess: RDPDesktopWorker {}

/// One owner for all main windows. Each child has a unique ID independent of the card.
@MainActor
final class RDPDesktopSessions: ObservableObject {
    static let shared = RDPDesktopSessions()
    enum Phase: Equatable {
        case opening, authenticating, unconfirmed, online
        var label: String {
            switch self {
            case .opening: "連線中"
            case .authenticating: "驗證中"
            case .unconfirmed: "登入待確認"
            case .online: "已連線"
            }
        }
    }
    @MainActor private final class Session {
        var target: RDPSelection
        let worker: RDPDesktopWorker
        let history: RDPDesktopHistoryStore
        let error: (String) -> Void
        var attempt = RDPDesktopAttempt()
        var approved = false
        var usedPassword = false
        var trust: RDPPeerCheck?
        var revoked = false
        var phase = Phase.opening

        init(_ target: RDPSelection, _ worker: RDPDesktopWorker, history: RDPDesktopHistoryStore,
             error: @escaping (String) -> Void) {
            self.history = history
            self.target = target
            self.worker = worker
            self.error = error
        }
        func matches(_ item: RDPSelection) -> Bool {
            guard item.id == target.id, item.generation == target.generation else { return false }
            return attempt.confirmed ? target.profile.sameTarget(as: item.profile) : item == target
        }
    }
    private var sessions: [UUID: Session] = [:]
    // A confirmed desktop may outlive deletion or a target edit. It must never
    // be recalled via the new target, but remains owned until it closes or we leave this account.
    private var unlinked: [UUID: Session] = [:]
    private let create: () -> RDPDesktopWorker
    private var subscriptions = Set<AnyCancellable>()
    private weak var source: RDPProfileStore?
    private var scope: String?
    init(create: @escaping () -> RDPDesktopWorker = { RDPDesktopProcess() }) {
        self.create = create
    }

    // Include desktops that outlived a card edit or deletion. The session
    // owner, not the visible card list, determines which work would stop.
    var activeAttempts: Set<UUID> {
        Set(sessions.values.map { $0.attempt.id }).union(unlinked.keys)
    }

    var interruptedBySignOut: Set<UUID> {
        guard let scope, scope != "local" else { return [] }
        return activeAttempts
    }

    func phase(_ selection: RDPSelection) -> Phase? {
        guard let session = sessions[selection.id], session.matches(selection) else { return nil }
        return session.phase
    }

    private func bind(_ store: RDPProfileStore) {
        guard source !== store else { return }
        closeAll()
        source = store
        scope = store.scope
        subscriptions.removeAll()
        store.$generation.dropFirst().sink { [weak self, weak store] generation in
            guard let self, let store else { return }
            if self.scope != store.scope {
                self.closeAll()
                self.scope = store.scope
            } else {
                // Pausing sync changes the generation without changing the account.
                for session in Array(self.sessions.values) {
                    guard session.attempt.confirmed else {
                        session.history.end(session.attempt.id, .changed)
                        self.remove(session, stop: true)
                        continue
                    }
                    let item = session.target
                    session.target = RDPSelection(profile: item.profile, generation: generation, version: item.version)
                }
            }
        }.store(in: &subscriptions)
        store.$partition.dropFirst().sink { [weak self] next in self?.invalidate(next) }.store(in: &subscriptions)
        NotificationCenter.default.publisher(for: NSApplication.willTerminateNotification)
            .sink { [weak self] _ in
                self?.closeAll(reason: .quit)
                self?.source?.desktopHistory.flush()
            }.store(in: &subscriptions)
    }

    private func invalidate(_ next: RDPPartition) {
        for (id, session) in Array(sessions) {
            let row = next.entries.first { $0.id == id }
            guard let row, !row.conflict, let profile = row.value,
                  profile.sameTarget(as: session.target.profile),
                  session.attempt.confirmed || (row.version == session.target.version && profile == session.target.profile)
            else {
                if session.attempt.confirmed {
                    unlinked[session.attempt.id] = session
                    remove(session, stop: false)
                } else {
                    session.history.end(session.attempt.id, .changed)
                    remove(session, stop: true)
                    session.error(RDPDesktopFailure.target.localizedDescription)
                }
                continue
            }
        }
    }

    private func remove(_ session: Session, stop: Bool) {
        guard sessions[session.target.id] === session else { return }
        sessions.removeValue(forKey: session.target.id)
        if stop { session.worker.stop() }
        objectWillChange.send()
    }
    func close(_ selection: RDPSelection) {
        guard let session = sessions[selection.id], session.matches(selection) else { return }
        session.history.end(session.attempt.id, session.attempt.confirmed ? .closed : .cancelled)
        remove(session, stop: true)
    }
    // A block revokes pending handoffs and clipboard access immediately.
    // Do not terminate an already logged-in desktop without explicit consent.
    func revoke(_ key: RDPTrustKey, scope: String) -> Set<UUID> {
        var active = Set<UUID>()
        for session in Array(sessions.values) + Array(unlinked.values) {
            guard session.trust?.scope == scope, session.trust?.key == key else { continue }
            session.revoked = true
            session.trust?.cancel()
            if session.attempt.confirmed {
                active.insert(session.attempt.id)
            } else {
                session.history.end(session.attempt.id, .certificate)
                remove(session, stop: true)
            }
        }
        return active
    }

    func closeRevoked(_ ids: Set<UUID>) {
        for session in Array(sessions.values) + Array(unlinked.values)
            where session.revoked && ids.contains(session.attempt.id) {
            session.history.end(session.attempt.id, .closed)
            unlinked.removeValue(forKey: session.attempt.id)
            remove(session, stop: false)
            session.worker.stop()
        }
    }

    func closeAll(reason: RDPDesktopRecord.Reason = .partition) {
        let old = Array(sessions.values) + Array(unlinked.values)
        sessions.removeAll()
        unlinked.removeAll()
        for session in old {
            session.history.end(session.attempt.id, reason)
            session.worker.stop()
        }
        if !old.isEmpty { objectWillChange.send() }
    }
    private func isCurrent(_ session: Session) -> Bool {
        guard sessions[session.target.id] === session, let store = source else { return false }
        return (try? store.current(session.target)) != nil
    }

    func open(_ item: RDPSelection, in store: RDPProfileStore, reviewed: Bool, gpu: Bool,
              error: @escaping (String) -> Void) throws {
        let entry = try store.current(item)
        guard !entry.confirmTarget || reviewed else { throw RDPDesktopFailure.target }
        let request = try item.profile.request()
        bind(store)
        NotificationCenter.default.post(name: RDPDesktopPreferences.willOpen, object: nil)
        if let existing = sessions[item.id] {
            guard existing.matches(item) else { throw RDPDesktopFailure.target }
            guard !existing.revoked else { throw RDPDesktopFailure.certificate }
            existing.worker.bringForward()
            return
        }
        let session = Session(item, create(), history: store.desktopHistory, error: error)
        if let worker = session.worker as? RDPDesktopProcess {
            let check = try RDPPeerCheck(key: RDPTrustKey(request), scope: store.scope,
                store: .shared, auth: LocalUserAuthentication(reason: "在這台 Mac 記住已核對的遠端桌面憑證")) {
                [weak self, weak session] in
                guard let self, let session, !session.revoked else { return false }
                return self.isCurrent(session)
            }
            session.trust = check
            let duplicate = store.selections.contains {
                $0.id != item.id && $0.profile.displayName == item.profile.displayName
            }
            let title = RDPDesktopTitle.make(request, name: item.profile.name, duplicate: duplicate)
            // ⌘K and target review can still be dismissing a panel or sheet.
            let parent = NSApp.keyWindow?.sheetParent ?? NSApp.mainWindow ?? NSApp.keyWindow
            let login = RDPDesktopLogin(parent: parent, request: request,
                                         title: title) { [weak self, weak store, weak session] peer in
                guard let self, let store, let session, session.approved, check.permitsDelivery(), self.isCurrent(session)
                else { throw RDPDesktopFailure.target }
                let secret = try store.loginPassword(item, peer: peer, reviewed: reviewed)
                session.usedPassword = secret != nil
                return secret
            }
            let dynamic = UserDefaults.standard.bool(forKey: RDPDesktopPreferences.dynamicResolution)
            worker.configure(title: title, login: login, check: check, dynamicResolution: dynamic,
                             screen: parent?.screen ?? NSScreen.main) { [weak self, weak session, weak store] in
                guard let self, let session, let store, self.source === store,
                      self.sessions[item.id] === session, session.approved,
                      !session.revoked, session.attempt.permitsTextTransfer, session.phase == .online,
                      let live = store.selections.first(where: { $0.id == item.id }),
                      session.matches(live), live.profile.sameTarget(as: item.profile),
                      let entry = try? store.current(live), !entry.confirmTarget, !entry.conflict
                else { return false }
                return true
            }
        }
        let id = session.attempt.id
        session.history.begin(id, card: item.id, profile: item.profile)
        sessions[item.id] = session
        objectWillChange.send()
        let worker = session.worker
        DispatchQueue.global(qos: .userInitiated).async { [self, session] in
            var failure: Error?
            do {
                try worker.run(request, gpu: gpu, token: id) {
                    DispatchQueue.main.sync { self.isCurrent(session) }
                } receive: { signal in
                    DispatchQueue.main.sync { self.consume(signal, for: session) }
                }
            } catch { failure = error }
            let result = failure
            DispatchQueue.main.async { self.finish(session, failure: result) }
        }
    }

    private func consume(_ signal: RDPDesktopSignal, for session: Session) -> Bool {
        guard (sessions[session.target.id] === session || unlinked[session.attempt.id] === session),
              session.attempt.terminal == nil else { return false }
        if !session.attempt.confirmed && !isCurrent(session) { return false }
        if signal == .confirmTarget {
            guard !session.approved, isCurrent(session) else { return false }
            session.approved = true
        }
        if [.logon, .longLogon, .plainLogon].contains(signal) && !session.approved { return false }
        let frame = RDPDesktopFrame(session.attempt.id, session.attempt.position + 1, signal)
        let first = session.attempt.consume(frame)
        if first {
            guard session.approved, let store = source,
                  let entry = try? store.current(session.target) else { return false }
            session.history.login(session.attempt.id, card: session.target)
            if entry.confirmTarget {
                do { try store.confirm(session.target) }
                catch { session.error(RDPStoreError.storage.localizedDescription) }
            }
        } else if signal == .ready {
            session.history.ready(session.attempt.id)
        }
        if let terminal = session.attempt.terminal {
            session.history.end(session.attempt.id, terminal.auditReason)
        }
        if signal == .rejected && session.usedPassword && !session.attempt.confirmed {
            do { try source?.rejectPassword(session.target) }
            catch { session.error(RDPStoreError.storage.localizedDescription) }
        }
        if signal == .ready { session.worker.bringForward() }
        let phase: Phase = session.attempt.confirmed ? .online :
            (session.attempt.login == .unconfirmed ? .unconfirmed : .authenticating)
        if session.phase != phase {
            session.phase = phase
            objectWillChange.send()
        }
        return true
    }

    private func finish(_ session: Session, failure: Error?) {
        let wasUnlinked = unlinked.removeValue(forKey: session.attempt.id) != nil
        guard wasUnlinked || sessions[session.target.id] === session else { return }
        if session.attempt.terminal == nil {
            let cause = (failure as? RDPDesktopFailure)?.auditReason ?? .unknown
            session.history.end(session.attempt.id, cause)
        }
        guard !wasUnlinked else { return }
        remove(session, stop: false)
        let reason: RDPDesktopFailure
        if let failure {
            reason = failure as? RDPDesktopFailure ?? .unavailable
        } else {
            switch session.attempt.terminal {
            case .closed, .cancelled: return
            case .rejected: reason = .denied
            case .trustFailed: reason = .certificate
            case .invalidStream, .none: reason = .invalid
            case .failed, .disconnected: reason = .interrupted
            }
        }
        session.error(reason.localizedDescription)
    }
}

private extension RDPDesktopAttempt.End {
    var auditReason: RDPDesktopRecord.Reason {
        switch self {
        case .closed: .closed
        case .cancelled: .cancelled
        case .rejected: .rejected
        case .disconnected: .lost
        case .trustFailed: .certificate
        case .invalidStream: .invalid
        case .failed: .unknown
        }
    }
}

private extension RDPDesktopFailure {
    var auditReason: RDPDesktopRecord.Reason {
        switch self {
        case .target: .changed
        case .unsupportedAddress: .unsupportedAddress
        case .unreachable: .network
        case .denied: .rejected
        case .certificate: .certificate
        case .invalid: .invalid
        case .unavailable: .unavailable
        case .interrupted: .lost
        case .cleanup: .unknown
        }
    }
}
#endif
