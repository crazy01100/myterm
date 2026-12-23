import Foundation

private final class MemoryRDPCloud: EncryptedCollectionBackend {
    var items: [UUID: BookmarkCloudDocument] = [:]
    var onWrite: (@MainActor () throws -> Void)?
    var loseResponse = false
    var reads = 0

    func fetch(ownerUID: String, idToken: String) async throws -> [BookmarkCloudDocument] {
        reads += 1
        return Array(items.values)
    }
    func write(_ record: EncryptedSyncRecord, expectedUpdateTime: String?, ownerUID: String, idToken: String) async throws {
        if let onWrite { self.onWrite = nil; try await onWrite() }
        guard record.recordType == .rdpProfile,
              items[record.id]?.updateTime == expectedUpdateTime else {
            throw FirestoreBookmarkBackendError.documentAlreadyExists
        }
        items[record.id] = .init(record: record, updateTime: "v\(record.revision)")
        if loseResponse { loseResponse = false; throw URLError(.networkConnectionLost) }
    }
}

@main
struct RDPProfileTests {
    static var checks = 0
    static func check(_ ok: Bool, _ description: String) {
        guard ok else { fatalError("FAIL: \(description)") }
        checks += 1
        print("PASS: \(description)")
    }
    static func rejects(_ description: String, _ work: () throws -> Void) {
        do { try work(); check(false, description) } catch { check(true, description) }
    }

    @MainActor static func main() async throws {
        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appendingPathComponent("MyTerm-rdp-\(UUID())")
        defer { try? fm.removeItem(at: dir) }
        let project = "demo-myterm", uid = "example"
        let owner = RDPSync.scope(project: project, uid: uid)
        let other = RDPSync.scope(project: project, uid: "another")
        let device = UUID(), cloud = MemoryRDPCloud()
        let key = try VaultMasterKey(rawRepresentation: Data(repeating: 9, count: 32), version: 1)
        func store(_ name: String) -> RDPProfileStore {
            RDPProfileStore(file: dir.appendingPathComponent(name + "/profiles.json"))
        }
        func sync(_ store: RDPProfileStore) async throws -> RDPSync.Result {
            try await RDPSync.perform(store: store, project: project, uid: uid, token: "fixture",
                key: key, device: device, backend: cloud, validate: {})
        }
        func edit(_ store: RDPProfileStore, _ change: (inout RDPProfile) -> Void) throws {
            let item = store.selections[0]
            var profile = item.profile
            change(&profile)
            try store.save(profile, replacing: item, generation: item.generation)
        }
        let a = store("A"), b = store("B")
        let group = UUID(), parent = UUID()
        let fixture = RDPProfile(name: "Test Lab", hostname: "desk.invalid", account: "DOMAIN\\user", groupID: group)
        try a.save(fixture, replacing: nil, generation: a.generation)
        check(store("A").selections.first?.profile == fixture, "local persistence without an account")
        let file = dir.appendingPathComponent("A/profiles.json")
        check(try (fm.attributesOfItem(atPath: file.path)[.posixPermissions] as? NSNumber)?.intValue == 0o600, "private file")
        check(try (fm.attributesOfItem(atPath: file.deletingLastPathComponent().path)[.posixPermissions] as? NSNumber)?.intValue == 0o700, "private folder")
        let saved = a.selections[0]
        a.bind(owner, enabled: false)
        check(a.selections.first?.profile == fixture && a.scope == "local", "sign-in alone leaves local cards unbound")
        a.bind(owner, enabled: true)
        rejects("stale account cannot connect") { _ = try a.current(saved) }
        check(a.selections.isEmpty && a.unbound == [fixture], "local settings require approval")
        _ = try await sync(a)
        check(cloud.items.isEmpty, "first sync never uploads unbound profiles")
        try a.adoptLocal(a.unbound, generation: a.generation)
        check(a.unbound.isEmpty && a.selections.count == 1, "adopt explicitly")
        check(try await sync(a) == .completed, "first encrypted upload")
        let record = cloud.items[fixture.id]!.record
        check(record.recordType == .rdpProfile && record.revision == 1, "RDP typed record")
        let serialized = try JSONEncoder().encode(record)
        check(!String(decoding: serialized, as: UTF8.self).contains("desk.invalid"), "wire record has no hostname")
        rejects("wrong owner") { _ = try RDPSync.decode(record, owner: other, key: key) }
        rejects("wrong project") { _ = try RDPSync.decode(record, owner: RDPSync.scope(project: "demo-b", uid: uid), key: key) }
        b.bind(owner, enabled: true)
        check(try await sync(b) == .completed && b.selections.first?.profile == fixture, "empty second Mac discovers records")
        let first = b.selections[0]
        check(try b.current(first).confirmTarget, "confirm remote target before launch")
        try b.confirm(first)
        check(try !b.current(first).confirmTarget, "local confirmation recorded")
        try edit(a) { $0.port = 3391 }
        _ = try await sync(a)
        _ = try await sync(b)
        rejects("target changed during handoff") { _ = try b.current(first) }
        check(try b.current(b.selections[0]).confirmTarget, "port change requires new approval")
        let snapshot = a.partition
        rejects("incomplete snapshot cannot delete") { try a.merge([], generation: a.generation, owner: owner) }
        check(a.partition == snapshot, "missing record leaves partition intact")
        let stale = RDPRemoteValue(id: fixture.id, value: fixture, revision: 1)
        rejects("revision rollback") { try a.merge([stale], generation: a.generation, owner: owner) }
        rejects("duplicate IDs") { try a.merge([stale, stale], generation: a.generation, owner: owner) }
        try edit(a) { $0.name = "from A" }
        try edit(b) { $0.name = "from B" }
        _ = try await sync(a)
        check(try await sync(b) == .conflicts, "offline edit conflict")
        check(b.conflicts.first?.baseline?.name == "from A" && b.conflicts.first?.value?.name == "from B", "both values retained")
        rejects("no launch with unresolved conflict") { _ = try b.current(b.selections[0]) }
        try b.resolve(b.conflicts[0], generation: b.generation, choice: .local)
        _ = try await sync(b)
        _ = try await sync(a)
        check(a.selections.first?.profile.name == "from B", "explicit conflict resolution")
        try edit(a) { $0.notes = "new edit" }
        try b.delete(b.selections[0])
        _ = try await sync(b)
        check(try await sync(a) == .conflicts, "delete against unsent edit")
        try a.resolve(a.conflicts[0], generation: a.generation, choice: .local)
        _ = try await sync(a)
        _ = try await sync(b)
        check(cloud.items[fixture.id]?.record.deleted == true && b.selections[0].id != fixture.id, "restoring a copy never resurrects the old ID")
        try edit(a) { $0.notes = "request" }
        cloud.onWrite = { try edit(a) { $0.notes = "newer" } }
        check(try await sync(a) == .pending, "local in-flight edit survives acknowledgement")
        cloud.loseResponse = true
        do { _ = try await sync(a); check(false, "lost response") } catch { check(true, "lost response") }
        check(try await sync(a) == .completed, "retry without duplicate")
        _ = try await sync(b)
        check(b.selections.count == 1 && b.selections[0].profile.notes == "newer", "retry converges")
        let last = b.selections[0]
        b.bind(other, enabled: true)
        check(b.selections.isEmpty && b.unbound.isEmpty, "switch owner hides previous owner")
        rejects("stale edit rejected") { try b.delete(last) }
        b.bind(nil, enabled: false)
        check(b.selections.isEmpty, "sign-out does not leak data")
        b.bind(owner, enabled: false)
        let reads = cloud.reads
        do { _ = try await sync(b); check(false, "disabled sync") } catch { check(cloud.reads == reads, "disabled sync performs no reads") }

        let g = store("groups")
        try g.save(fixture, replacing: nil, generation: g.generation)
        rejects("failed group removal") { try g.deleteGroup(id: group, parent: parent) { throw RDPStoreError.storage } }
        check(g.selections.first?.profile.groupID == group, "failed group deletion preserves membership")
        try g.deleteGroup(id: group, parent: parent) {}
        check(store("groups").selections.first?.profile.groupID == parent, "group promotion persists")
        let another = RDPProfile(name: fixture.name, hostname: fixture.hostname, account: "ops@example.invalid")
        try g.save(another, replacing: nil, generation: g.generation)
        check(g.selections.count == 2, "same address can have multiple accounts")
        let broken = RDPProfileStore(file: file) { _, _ in throw RDPStoreError.storage }
        broken.bind(owner, enabled: false)
        let old = broken.partition
        rejects("disk failure") { try broken.delete(broken.selections[0]) }
        check(broken.partition == old, "no optimistic data loss")
        let bad = Data("{\"schemaVersion\":99,\"partitions\":{}}".utf8)
        try bad.write(to: file)
        let blocked = store("A")
        rejects("future schema blocks writes") { try blocked.save(fixture, replacing: nil, generation: blocked.generation) }
        check(try Data(contentsOf: file) == bad, "unknown format not overwritten")
        if CommandLine.arguments.dropFirst().elementsEqual(["--emulator"]) {
            try await emulatorRoundTrip(root: dir, key: key, fixture: fixture)
        }
        print("RDP profiles: \(checks) checks passed")
    }

    /// Explicit integration mode. No installed cloud configuration, credentials,
    /// persistent session, redirects or non-loopback targets.
    private final class LoopbackOnly: NSObject, URLSessionTaskDelegate {
        func urlSession(_ session: URLSession, task: URLSessionTask,
                        willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                        completionHandler: @escaping (URLRequest?) -> Void) {
            completionHandler(nil)
        }
    }

    @MainActor private static func emulatorRoundTrip(root: URL, key: VaultMasterKey, fixture: RDPProfile) async throws {
        let config = URLSessionConfiguration.ephemeral
        config.connectionProxyDictionary = [:]
        config.timeoutIntervalForRequest = 10
        let transport = URLSession(configuration: config, delegate: LoopbackOnly(), delegateQueue: nil)
        defer { transport.invalidateAndCancel() }
        let endpoint = URL(string: "http://127.0.0.1:9099/identitytoolkit.googleapis.com/v1/accounts:signUp?key=demo-myterm")!
        var request = URLRequest(url: endpoint)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = Data(#"{"returnSecureToken":true}"#.utf8)
        let (data, response) = try await transport.data(for: request)
        guard (response as? HTTPURLResponse)?.statusCode == 200,
              let auth = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let uid = auth["localId"] as? String, let token = auth["idToken"] as? String
        else { throw RDPStoreError.invalid }
        let project = "demo-myterm"
        let scope = RDPSync.scope(project: project, uid: uid)
        let backend = FirestoreEncryptedCollection(collection: .rdpProfiles, projectID: project,
            session: transport, apiRoot: URL(string: "http://127.0.0.1:8080/v1")!)
        let first = RDPProfileStore(file: root.appendingPathComponent("emulator-a/profiles.json"))
        let second = RDPProfileStore(file: root.appendingPathComponent("emulator-b/profiles.json"))
        first.bind(scope, enabled: true)
        second.bind(scope, enabled: true)
        let a = UUID(), b = UUID()
        func send(_ store: RDPProfileStore) async throws {
            let result = try await RDPSync.perform(store: store, project: project, uid: uid, token: token,
                key: key, device: store === first ? a : b, backend: backend, validate: {})
            guard result == .completed else { throw RDPStoreError.conflict }
        }
        try first.save(fixture, replacing: nil, generation: first.generation)
        try await send(first)
        try await send(second)
        check(second.selections.first?.profile == fixture, "emulator A to B create")
        var edit = fixture
        edit.hostname = "updated.invalid"
        edit.account = "user@example.invalid"
        try second.save(edit, replacing: second.selections.first, generation: second.generation)
        try await send(second)
        try await send(first)
        check(first.selections.first?.profile == edit, "emulator B to A update")
        check(try first.current(first.selections[0]).confirmTarget, "emulator changed destination needs approval")
        try first.delete(first.selections[0])
        try await send(first)
        try await send(second)
        check(second.selections.isEmpty && second.partition.entries.first?.revision == 3, "emulator synchronized tombstone")
    }
}
