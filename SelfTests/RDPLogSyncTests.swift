import Foundation

private actor TestLogCloud: RDPLogBackend {
    var rows: [UUID: EncryptedSyncRecord] = [:]
    var deny = false
    func setDenied(_ denied: Bool) { deny = denied }
    var failAfterWrite = false
    var race: EncryptedSyncRecord?
    var hook: (@MainActor () -> Void)?
    var reference: Date? = Date().addingTimeInterval(5)
    func setDate(_ date: Date?) { reference = date }
    func loseResponse() { failAfterWrite = true }
    func insert(_ row: EncryptedSyncRecord) { rows[row.id] = row }
    func setRace(_ row: EncryptedSyncRecord) { race = row }
    func duringFetch(_ action: @escaping @MainActor () -> Void) { hook = action }

    func fetchSnapshot(ownerUID: String, idToken: String) async throws -> FirestoreConnectionAuditSnapshot {
        if deny { throw FirestoreConnectionAuditBackendError.permissionDenied }
        if let hook { self.hook = nil; await hook() }
        return .init(records: Array(rows.values), serverDate: reference)
    }
    func create(_ record: EncryptedSyncRecord, ownerUID: String, idToken: String) async throws -> EncryptedSyncRecord {
        if let race { self.race = nil; rows[race.id] = race }
        guard rows[record.id] == nil else { throw FirestoreConnectionAuditBackendError.documentAlreadyExists }
        rows[record.id] = record
        if failAfterWrite { failAfterWrite = false; throw URLError(.networkConnectionLost) }
        return record
    }
    func existing(_ id: UUID, ownerUID: String, idToken: String) async throws -> EncryptedSyncRecord {
        guard let row = rows[id] else { throw RDPStoreError.invalid }
        return row
    }
    func delete(recordID: UUID, ownerUID: String, idToken: String) async throws {
        rows[recordID] = nil
    }
}

/// Only used with the localhost demo project. Some emulator builds omit HTTP Date.
/// Check the fail-closed path separately, then provide an explicit clock for the transport test.
private struct LocalTimedLogs: RDPLogBackend {
    let wrapped: FirestoreConnectionAuditBackend

    func fetchSnapshot(ownerUID: String, idToken: String) async throws -> FirestoreConnectionAuditSnapshot {
        precondition(wrapped.projectID == "demo-myterm" && wrapped.apiRoot.absoluteString == "http://127.0.0.1:8080/v1")
        let snapshot = try await wrapped.fetchSnapshot(ownerUID: ownerUID, idToken: idToken)
        return .init(records: snapshot.records, serverDate: snapshot.serverDate ?? Date())
    }
    func create(_ record: EncryptedSyncRecord, ownerUID: String, idToken: String) async throws -> EncryptedSyncRecord {
        try await wrapped.create(record, ownerUID: ownerUID, idToken: idToken)
    }
    func existing(_ id: UUID, ownerUID: String, idToken: String) async throws -> EncryptedSyncRecord {
        try await wrapped.existing(id, ownerUID: ownerUID, idToken: idToken)
    }
    func delete(recordID: UUID, ownerUID: String, idToken: String) async throws {
        try await wrapped.delete(recordID: recordID, ownerUID: ownerUID, idToken: idToken)
    }
}

extension RDPProfileTests {
    @MainActor
    static func verifyDesktopLogs(in dir: URL, key: VaultMasterKey) async throws {
        let owner = RDPSync.scope(project: "demo", uid: "alice")
        let other = RDPSync.scope(project: "demo", uid: "other")
        let cloud = TestLogCloud()
        let notebook = ConnectionLogSource(id: UUID(), name: "Test Notebook", kind: .notebook)
        let desktop = ConnectionLogSource(id: UUID(), name: "Test Studio", kind: .desktop)
        let card = RDPProfile(name: "Synthetic", hostname: "rdp.invalid", account: "user")
        let aFile = dir.appendingPathComponent("logsA/profiles.json")
        let bFile = dir.appendingPathComponent("logsB/profiles.json")
        let a = RDPProfileStore(file: aFile), b = RDPProfileStore(file: bFile)
        a.bind(owner, enabled: true)
        b.bind(owner, enabled: true)
        a.desktopHistory.sourceProvider = { notebook }
        b.desktopHistory.sourceProvider = { desktop }
        defer { a.desktopHistory.flush(); b.desktopHistory.flush() }
        func sync(_ store: RDPProfileStore) async throws {
            try await RDPLogSync.perform(store: store, project: "demo", uid: "alice", token: "fixture",
                                         key: key, backend: cloud, validate: {})
        }
        for (name, kind) in [("MacBook Pro (14-inch, M6)", ConnectionLogSource.Kind.notebook),
                             ("MacBook Air", .notebook), ("Mac Studio", .desktop), ("Mac mini", .desktop),
                             ("Mac Pro", .desktop), ("iMac", .iMac), ("Unspecified", .unknown)] {
            check(ConnectionLogSource.Kind(product: name) == kind, "local model classification \(kind.rawValue)")
        }
        try a.save(card, replacing: nil, generation: a.generation)
        let first = a.selections[0], id = UUID()
        let history = a.desktopHistory
        history.begin(id, card: card.id, profile: card)
        history.ready(id)
        let active = history.index.records[0]
        rejects("ongoing session excluded from wire") { _ = try RDPLogSync.seal(active, owner: owner, key: key) }
        history.login(id, card: first)
        try await sync(a)
        check(await cloud.rows.isEmpty, "no heartbeat while connected")
        history.end(id, .lost)
        history.end(id, .closed)
        let original = history.index.records[0]
        check(original.source == notebook && original.state == .interrupted && original.confirmedAt != nil &&
              history.localFinals == 1, "interruption preserves success, source and one terminal event")
        let sealed = try RDPLogSync.seal(original, owner: owner, key: key)
        check(try RDPLogSync.open(sealed, owner: owner, key: key) == original, "authenticated exact roundtrip")
        let wire = String(decoding: try JSONEncoder().encode(sealed), as: UTF8.self)
        check(!wire.contains(notebook.name) && !wire.contains(card.name) && !wire.contains(notebook.id.uuidString),
              "source and card are encrypted")
        rejects("wrong project or UID") { _ = try RDPLogSync.open(sealed, owner: other, key: key) }
        rejects("SSH decoder rejects desktop payload") {
            _ = try ConnectionAuditSyncCodec.decrypt(sealed, ownerUID: owner, masterKey: key)
        }
        let damaged = ConnectionAuditSyncCodec.cloudRecord(type: .rdpConnectionAudit, id: id, ciphertext: Data([7]),
            nonce: sealed.nonce, authenticationTag: sealed.authenticationTag,
            keyVersion: key.version, formatVersion: sealed.formatVersion)
        rejects("damaged ciphertext refused") { _ = try RDPLogSync.open(damaged, owner: owner, key: key) }
        await cloud.loseResponse()
        do { try await sync(a); check(false, "lost write response") }
        catch { check(true, "lost response not counted as success") }
        try await sync(a)
        try await sync(b)
        check(await cloud.rows.count == 1, "retry converges without duplicate")
        check(b.desktopHistory.index.records == [original] && b.desktopHistory.index.mostRecent.isEmpty,
              "history received before card does not promote unknown host")
        try b.merge([.init(id: card.id, value: card, revision: 1)], generation: b.generation, owner: owner)
        let second = b.selections[0]
        check(second.version != first.version && b.desktopHistory.index.lastSuccess(second) == original.confirmedAt,
              "different local versions converge when card arrives")
        try await sync(b)
        let rows = LocalConnectionItem.timeline(ssh: [], desktop: b.desktopHistory.index.records,
            profiles: [], search: "Notebook", includeSSH: { _ in true }, includeDesktop: { _ in true })
        check(rows.count == 1, "device snapshot remains searchable without the host")
        var copy = card
        copy.name = "Renamed"
        try b.save(copy, replacing: second, generation: b.generation)
        check(b.desktopHistory.index.lastSuccess(b.selections[0]) == original.confirmedAt &&
              b.desktopHistory.index.records.first?.cardName == card.name, "rename keeps order and historic name")
        let cancelled = UUID()
        b.desktopHistory.begin(cancelled, card: card.id, profile: copy)
        b.desktopHistory.end(cancelled, .cancelled)
        let final = b.desktopHistory.index.records.first { $0.id == cancelled }!
        await cloud.setRace(try RDPLogSync.seal(final, owner: owner, key: key))
        try await sync(b)
        try await sync(a)
        check(history.index.records.first { $0.id == cancelled }?.source == desktop &&
              history.index.lastSuccess(first) == original.confirmedAt, "identical concurrent create and reverse cancel")
        copy.port = 3390
        try b.save(copy, replacing: b.selections[0], generation: b.generation)
        try await sync(b)
        check(b.desktopHistory.index.lastSuccess(b.selections[0]) == nil, "old port never promotes new endpoint")
        copy.port = card.port
        try b.save(copy, replacing: b.selections[0], generation: b.generation)
        try await sync(b)
        check(b.desktopHistory.index.lastSuccess(b.selections[0]) == nil, "returning to an old target cannot replay recency")
        try b.delete(b.selections[0])
        check(b.desktopHistory.index.mostRecent.isEmpty, "deleted target removed from ranking")
        let blocked = RDPDesktopHistoryStore(root: dir.appendingPathComponent("write-error"),
            write: { _,_ in throw RDPStoreError.storage })
        blocked.bind(owner, partition: .init())
        do {
            try await blocked.mergeForSync([original], partition: .init(), owner: owner, reference: Date())
            check(false,"persistence unavailable")
        } catch { check(blocked.error != nil, "disk failure visible") }
        await cloud.setDenied(true)
        let offline = a.desktopHistory.index
        do { try await sync(a); check(false, "missing Rules refused") }
        catch FirestoreConnectionAuditBackendError.permissionDenied {
            check(offline == a.desktopHistory.index, "missing Rules preserve local history")
        }
        await cloud.setDenied(false)
        await cloud.setDate(nil)
        do { try await sync(a); check(false, "missing clock") }
        catch { check(true, "no cleanup without server date") }
        await cloud.setDate(Date().addingTimeInterval(5))
        let before = history.index
        var collision = original
        collision.cardName = "different"
        await cloud.insert(try RDPLogSync.seal(collision, owner: owner, key: key))
        do { try await sync(a); check(false, "same ID collision") }
        catch { check(history.index == before, "conflict preserves local data") }
        await cloud.insert(sealed)
        await cloud.duringFetch { a.bind(other, enabled: true) }
        do { try await sync(a); check(false, "stale account") }
        catch { check(history.index.records.isEmpty, "account switched before merge") }
        a.bind(owner, enabled: true)
        check(history.index.records.count == 2, "original partition restored")
        await cloud.setDate(Date().addingTimeInterval(31*86400))
        try await sync(a)
        check(await cloud.rows.isEmpty, "server-time expiration removes both records")
        check(history.index.records.isEmpty && history.index.lastSuccess(first) == original.confirmedAt,
              "retention does not reset successful ordering")
        try await sync(b)
        check(await cloud.rows.isEmpty, "offline client cannot revive expired logs")
        try verifyMigration(card, owner: owner, key: key)
        try await verifyLogStatus(in: dir)
    }

    @MainActor private static func verifyMigration(_ card: RDPProfile, owner: String, key: VaultMasterKey) throws {
        let row = RDPEntry(id: card.id, value: card)
        let selection = RDPSelection(profile: card, generation: UUID(), version: row.version)
        let now = Date(timeIntervalSince1970: 1_760_000_000)
        let part = RDPPartition(entries: [row])
        var old = RDPDesktopIndex()
        let id = UUID()
        old.begin(id, card: card.id, at: now)
        old.login(id, card: selection, at: now)
        old.end(id, .closed, at: now)
        var json = try JSONSerialization.jsonObject(with: JSONEncoder().encode(old)) as! [String: Any]
        json["schema"] = 1
        let bytes = try JSONSerialization.data(withJSONObject: json)
        var restored = try JSONDecoder().decode(RDPDesktopIndex.self, from: bytes)
        restored.reconcile(previous: nil, current: part, now: now)
        check(restored.schema == 2 && restored.records[0].source == nil && restored.records[0].cardName == nil,
              "legacy source and name not fabricated")
        check(restored.records[0].target == card.historyTarget && restored.lastSuccess(selection) == now,
              "legacy exact success mark promotes the same target")
        var stale = try JSONDecoder().decode(RDPDesktopIndex.self, from: bytes)
        var altered = row
        altered.version = UUID()
        stale.reconcile(previous: nil, current: .init(entries: [altered]), now: now)
        check(stale.mostRecent.isEmpty && stale.records[0].target == nil, "unverified legacy target cannot promote")
        var larger = RDPDesktopIndex()
        let samples = (0...1004).map { i in
            RDPDesktopRecord(id: UUID(), cardID: card.id, startedAt: now.addingTimeInterval(Double(-i)),
                             endedAt: now, state: .failed, reason: .network)
        }
        let active = UUID()
        larger.begin(active, card: card.id, at: now.addingTimeInterval(-5000))
        try larger.mergeFinal(samples, partition: part, now: now)
        check(larger.records.count == 1000 && larger.records.contains { $0.id == active },
              "union bounded to 1000, active retained")
        var invalid = samples[0]
        invalid.reason = .closed
        rejects("invalid result and reason") { _ = try RDPLogSync.seal(invalid, owner: owner, key: key) }
        rejects("duplicate IDs across pages not merged") {
            try larger.mergeFinal([samples[0],samples[0]], partition: part, now: now)
        }
        var interrupted = RDPDesktopIndex()
        interrupted.begin(id, card: card.id, at: now, profile: card)
        interrupted.login(id, card: selection, at: now)
        interrupted.recover()
        let wire = try RDPLogSync.seal(interrupted.records[0], owner: owner, key: key)
        let recovered = try RDPLogSync.open(wire, owner: owner, key: key)
        check(recovered.reason == .previousRun && recovered.endedAt == nil &&
              recovered.duration(at: now) == nil, "unclean exit retains login but never invents end time")
        let device = ConnectionLogSource.snapshot(id: UUID(), name: "Fixture")
        check(device.name == "Fixture" && !device.kind.symbol.isEmpty, "shared origin snapshot")
        var ssh = HostProfile()
        ssh.id = card.id
        var sshIndex = ConnectionAuditIndex()
        _ = sshIndex.begin(sessionID: UUID(), host: ssh, username: "fixture", at: now,
                           sourceDeviceID: device.id, sourceDeviceName: device.name, sourceDeviceKind: device.kind)
        check(sshIndex.records[0].sourceDeviceKind == device.kind &&
              sshIndex.records[0].sourceDeviceName == device.name, "SSH stores same origin as native desktop")
    }

    @MainActor private static func verifyLogStatus(in dir: URL) async throws {
        let name = "myterm.logtests." + UUID().uuidString
        let defaults = UserDefaults(suiteName: name)!
        defer { defaults.removePersistentDomain(forName: name) }
        let journal = SyncDiagnosticsJournal(file: dir.appendingPathComponent("events.json"))
        let scheduler = AutomaticSyncCoordinator(defaults: defaults, journal: journal)
        var scope = "one"
        var ssh: SyncAttemptOutcome = .completed
        var desktop: SyncAttemptOutcome = .failed("fixture")
        var metadata: SyncAttemptOutcome = .completed
        scheduler.configure(context: { .init(scope: scope, enabled: true, logScope: scope) },
                            prepare: {}, metadata: { _ in metadata }, logs: { _ in ssh },
                            desktopLogs: { _ in desktop })
        func run() async throws {
            scheduler.request(.manual)
            for _ in 0..<100 where scheduler.isRunning { try await Task.sleep(for: .milliseconds(10)) }
            check(!scheduler.isRunning, "combined round finished")
        }
        try await run()
        check(scheduler.logsMessage == "RDP 同步失敗" && scheduler.lastLogsSuccess == nil &&
              scheduler.lastSuccessfulSyncAt == nil, "one failed worker blocks shared success")
        ssh = .failed("fixture")
        desktop = .completed
        try await run()
        check(scheduler.logsMessage == "SSH 同步失敗" && scheduler.lastLogsSuccess == nil,
              "different rounds cannot combine")
        desktop = .failed("fixture")
        try await run()
        check(scheduler.logsMessage == "同步失敗" && scheduler.logsHaveError, "both workers failed")
        desktop = .completed
        ssh = .completed
        metadata = .failed("fixture")
        try await run()
        let time = scheduler.lastLogsSuccess
        check(time != nil && scheduler.logsMessage == "同步完成" && scheduler.lastSuccessfulSyncAt == nil,
              "Logs time is independent of unrelated workers")
        metadata = .completed
        try await run()
        let last = scheduler.lastLogsSuccess
        check(last != nil && scheduler.lastSuccessfulSyncAt != nil, "all workers succeeded")
        desktop = .waiting("not yet")
        try await run()
        check(scheduler.lastLogsSuccess == last && scheduler.logsMessage == "RDP 等待同步",
              "waiting keeps previous time")
        scope = "two"
        try await run()
        check(scheduler.lastLogsSuccess == nil, "last successful Logs time scoped to owner")
        await journal.flush()
    }

    @MainActor static func verifyEmulatorLogs(first: RDPProfileStore, second: RDPProfileStore,
        session: URLSession, project: String, uid: String, token: String, key: VaultMasterKey) async throws {
        let backend = FirestoreConnectionAuditBackend(projectID: project, collection: .desktop,
            session: session, apiRoot: URL(string: "http://127.0.0.1:8080/v1")!)
        let initial = try await backend.fetchSnapshot(ownerUID: uid, idToken: token)
        let timed = LocalTimedLogs(wrapped: backend)
        if initial.serverDate == nil {
            check(initial.records.isEmpty, "emulator missing HTTP Date, testing rejection before using synthetic clock")
            do {
                try await RDPLogSync.perform(store: first, project: project, uid: uid, token: token,
                                             key: key, backend: backend, validate: {})
                check(false, "emulator missing server clock")
            } catch FirestoreConnectionAuditBackendError.invalidResponse {
                check(true, "emulator without server date stops production sync")
            }
        } else { check(initial.records.isEmpty, "emulator supplied server clock") }
        fflush(stdout)
        let notebook = ConnectionLogSource(id: UUID(), name: "Fixture Laptop", kind: .notebook)
        let studio = ConnectionLogSource(id: UUID(), name: "Fixture Desktop", kind: .desktop)
        first.desktopHistory.sourceProvider = { notebook }
        second.desktopHistory.sourceProvider = { studio }
        func sync(_ device: RDPProfileStore) async throws {
            try await RDPLogSync.perform(store: device, project: project, uid: uid,
                token: token, key: key, backend: timed, validate: {})
        }
        func connect(_ store: RDPProfileStore, _ success: Bool) -> UUID {
            let history = store.desktopHistory
            let card = store.selections[0], id = UUID()
            history.begin(id, card: card.id, profile: card.profile)
            if success { history.login(id, card: card) }
            history.end(id, success ? .closed : .network)
            return id
        }
        let a = connect(first, true)
        try await sync(first)
        try await sync(second)
        let h = second.desktopHistory.index
        check(h.records.count == 1 && h.records.first?.source == notebook,
              "emulator laptop origin arrives on desktop")
        let last = h.lastSuccess(second.selections[0])
        check(last != nil && last == first.desktopHistory.index.lastSuccess(first.selections[0]),
              "emulator success ranking converges")
        let b = connect(second, false)
        try await sync(second)
        try await sync(first)
        check(first.desktopHistory.index.records.first { $0.id == b }?.source == studio &&
              first.desktopHistory.index.lastSuccess(first.selections[0]) == last,
              "emulator reverse failure leaves ranking unchanged")
        _ = connect(second, true)
        try await sync(second)
        try await sync(first)
        try await sync(first)
        check(first.desktopHistory.index.records.count == 3 &&
              first.desktopHistory.index.lastSuccess(first.selections[0]) == second.desktopHistory.index.lastSuccess(second.selections[0]),
              "emulator reverse success and duplicate suppression")
        let wire = try await backend.existing(a, ownerUID: uid, idToken: token)
        let decrypted = try RDPLogSync.open(wire, owner: RDPSync.scope(project: project, uid: uid), key: key)
        check(decrypted.source == notebook && decrypted.id == a, "emulator exact encrypted event readback")
        let ssh = FirestoreConnectionAuditBackend(projectID: project, session: session,
            apiRoot: URL(string: "http://127.0.0.1:8080/v1")!)
        check(try await ssh.fetchSnapshot(ownerUID: uid, idToken: token).records.isEmpty,
              "emulator old SSH collection unchanged")
    }
}
