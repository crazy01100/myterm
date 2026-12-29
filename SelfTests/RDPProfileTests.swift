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
        check(try await sync(a).outcome == .completed && cloud.items.isEmpty,
              "empty account completes without uploading unapproved profiles")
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
        #if MYTERM_SELF_TESTS
        try await verifyLocalVault(in: dir, key: key)
        #endif
        try await verifyPasswords(in: dir, key: key)
        try await verifyDesktopLogs(in: dir, key: key)
        try await verifySetupAndScheduling(in: dir, key: key)
        if CommandLine.arguments.dropFirst().elementsEqual(["--emulator"]) {
            try await emulatorRoundTrip(root: dir, key: key, fixture: fixture)
        }
        print("RDP profiles: \(checks) checks passed")
    }

    #if MYTERM_SELF_TESTS
    @MainActor
    private static func verifyLocalVault(in dir: URL, key: VaultMasterKey) async throws {
        let environment = ProcessInfo.processInfo.environment
        guard let service = environment["MYTERM_SECRET_VAULT_KEYCHAIN_SERVICE"],
              service.hasPrefix("tw.local.MySSHClient.tests."), service.hasSuffix(".rdp"),
              let path = environment["MYTERM_SECRET_VAULT_FILE"],
              path.hasSuffix("/rdp-vault.json"), path.contains("/MyTerm-rdp-profile-tests."),
              LocalSecretVaultStore.fileURLForTesting.path == path, !FileManager.default.fileExists(atPath: path)
        else { throw RDPStoreError.storage }
        defer { LocalSecretVaultStore.resetForTesting() }
        let file = dir.appendingPathComponent("protected/cards.json")
        let card = RDPProfile(name: "Test", hostname: "test.invalid", account: "user")
        let bytes = Data("vault-only-測試-one".utf8)
        let peer = String(repeating: "a", count: 64)
        let ssh = Data("independent".utf8)
        try LocalSecretVaultStore.save(ssh, service: KeychainStore.service, account: card.id.uuidString)
        let store = RDPProfileStore(file: file, vault: .local)
        try store.save(card, replacing: nil, generation: store.generation, password: bytes)
        LocalSecretVaultStore.clearCachedRootKeyForTesting()
        let reopened = RDPProfileStore(file: file, vault: .local)
        check(try reopened.loginPassword(reopened.selections[0], peer: peer, reviewed: true) == bytes,
              "encrypted local storage survives root-key reload")
        for url in [file, LocalSecretVaultStore.fileURLForTesting] {
            let raw = try Data(contentsOf: url)
            check(raw.range(of: bytes) == nil && raw.range(of: Data(bytes.base64EncodedString().utf8)) == nil,
                  "storage contains no clear credential")
        }
        try reopened.delete(reopened.selections[0])
        check(try RDPPasswordVault.local.read().isEmpty &&
              LocalSecretVaultStore.data(service: KeychainStore.service, account: card.id.uuidString) == ssh,
              "RDP deletion leaves SSH entry with the same card ID")
        try await verifyOfflineStartup(in: dir, key: key)
    }

    @MainActor
    private static func verifyOfflineStartup(in dir: URL, key: VaultMasterKey) async throws {
        let project = "demo-offline", uid = "owner"
        let owner = RDPSync.scope(project: project, uid: uid)
        let other = RDPSync.scope(project: project, uid: "other")
        let suite = "tw.local.MySSHClient.tests.desktop." + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        func cached(_ id: String = "demo-offline") -> String? {
            CloudSessionKeychainStore.offlineRDPScope(projectID: id, legacyImportPolicy: .isolatedChannel,
                                                        defaults: defaults)
        }
        let file = dir.appendingPathComponent("cold/cards.json")
        let secret = Data("synthetic-offline-secret".utf8)
        let profile = RDPProfile(name: "Offline", hostname: "offline.invalid", account: "user")
        let peer = String(repeating: "c", count: 64)
        let first = RDPProfileStore(file: file, vault: .local)
        first.bind(owner, enabled: true)
        try first.save(profile, replacing: nil, generation: first.generation, password: secret)
        let id = UUID()
        first.desktopHistory.sourceProvider = { .init(id: UUID(), name: "Fixture", kind: .notebook) }
        first.desktopHistory.begin(id, card: profile.id, profile: profile)
        first.desktopHistory.ready(id)
        first.desktopHistory.login(id, card: first.selections[0])
        first.desktopHistory.end(id, .closed)
        first.desktopHistory.flush()
        first.bind(other, enabled: true)
        var twin = profile
        twin.name = "Other"
        try first.save(twin, replacing: nil, generation: first.generation, password: Data("not-owner".utf8))
        try CloudSessionKeychainStore.saveRefreshToken("before-reset", projectID: project, rdpScope: owner, defaults: defaults)
        check(cached() == nil, "isolated reset cannot be bypassed by offline hint")
        try CloudSessionKeychainStore.resetIsolatedChannelSessionIfNeeded(
            projectID: project, legacyImportPolicy: .isolatedChannel, defaults: defaults)
        check(cached() == nil, "reset retires previous binding")
        try CloudSessionKeychainStore.saveRefreshToken("old-format", projectID: project, defaults: defaults)
        check(cached() == nil && RDPProfileStore(file: file, initialScope: cached()).selections.isEmpty,
              "legacy session cannot infer account from inventory lastScope")
        let token = "synthetic-verified-session"
        try CloudSessionKeychainStore.saveRefreshToken(token, projectID: project, rdpScope: owner, defaults: defaults)
        LocalSecretVaultStore.clearCachedRootKeyForTesting()
        check(cached() == owner && cached("different-project") == nil, "verified scope survives cold vault reopen for its own project")
        rejects("malformed owner cannot replace either part of the verified session") {
            try CloudSessionKeychainStore.saveRefreshToken("wrong", projectID: project, rdpScope: "local", defaults: defaults)
        }
        check(try cached() == owner && CloudSessionKeychainStore.refreshToken(projectID: project,
                  legacyImportPolicy: .isolatedChannel) == token, "invalid update preserves previous token and scope")
        let missing = RDPProfileStore(file: file, initialScope: RDPSync.scope(project: project, uid: "unknown"))
        check(missing.scope == "local" && missing.selections.isEmpty, "unseen owner never selects a different saved partition")
        let cold = RDPProfileStore(file: file, vault: .local, initialScope: cached())
        check(cold.scope == owner && !cold.syncEnabled && cold.selections.map(\.profile) == [profile],
              "first inventory selects verified partition even when last edit belonged to another account")
        let original = cold.selections[0]
        check(cold.desktopHistory.index.records.map(\.id) == [id] && cold.desktopHistory.index.lastSuccess(original) != nil,
              "cold history and successful ordering belong to the current partition")
        check(try cold.loginPassword(original, peer: peer, reviewed: true) == secret,
              "offline login uses exact owner and saved password")
        check(try cold.loginPassword(original, peer: String(repeating: "d", count: 64), reviewed: true) == nil,
              "offline access keeps peer mismatch protection")
        cold.bind(owner, enabled: true, recovering: true)
        rejects("restoring session cannot authorize a sync") {
            try cold.validateSync(cold.generation, owner: owner)
        }
        let cloud = MemoryRDPCloud()
        func sync() async throws -> RDPSync.Result {
            try await RDPSync.perform(store: cold, project: project, uid: uid, token: "fixture",
                key: key, device: UUID(), backend: cloud, validate: {})
        }
        do { _ = try await sync(); check(false, "offline sync allowed") }
        catch { check(cloud.reads == 0 && cloud.items.isEmpty, "no network or upload while awaiting session") }
        var edited = profile
        edited.name = "Edited without network"
        try cold.save(edited, replacing: original, generation: original.generation)
        let pending = cold.selections[0]
        check(RDPProfileStore(file: file, vault: .local, initialScope: cached()).selections.first?.profile == edited,
              "offline edits persist to their own partition")
        cold.bind(owner, enabled: true)
        check(try cold.current(pending).value == edited && cold.syncEnabled,
              "verified recovery preserves an in-flight selection for the same owner")
        check(try await sync() == .completed && cloud.items.count == 1, "recovery synchronizes pending edit once")
        let sent = try RDPSync.decode(cloud.items[profile.id]!.record, owner: owner, key: key)
        check(sent.value == edited && sent.password == secret, "only current owner offline edits reached encrypted sync")
        let epoch = cold.generation
        cold.bind(owner, enabled: false)
        check(cold.scope == owner && !cold.syncEnabled && cold.generation != epoch, "explicit pause invalidates previous workers")
        let paused = cold.selections[0]
        cold.bind(other, enabled: true)
        rejects("same UUID under a different account invalidates old selection") { _ = try cold.current(paused) }
        check(cold.selections.first?.profile == twin && cold.desktopHistory.index.records.isEmpty, "switch changes cards and logs")
        cold.bind(nil, enabled: false, recovering: true)
        check(cold.scope == "local" && cold.selections.isEmpty, "no verified owner cannot retain previous cloud cards")
        try LocalSecretVaultStore.save(Data("rotated-without-binding".utf8),
                                        service: "tw.local.MySSHClient.firebase-session", account: project)
        check(cached() == nil, "mismatched refresh token cannot select an old partition")
        try CloudSessionKeychainStore.saveRefreshToken(token, projectID: project, rdpScope: owner, defaults: defaults)
        CloudSessionKeychainStore.invalidateOfflineRDP(projectID: project, defaults: defaults)
        check(cached() == nil, "explicit refusal clears offline access on next launch")
        try CloudSessionKeychainStore.saveRefreshToken(token, projectID: project, rdpScope: other, defaults: defaults)
        check(cached() == other, "successful account change binds only the new owner")
        try CloudSessionKeychainStore.deleteRefreshToken(projectID: project, defaults: defaults)
        check(cached() == nil && RDPProfileStore(file: file, initialScope: cached()).selections.isEmpty,
              "sign-out survives restart without deleting account files")
        let inventory = try Data(contentsOf: file)
        let vault = try Data(contentsOf: LocalSecretVaultStore.fileURLForTesting)
        check([inventory, vault].allSatisfy { data in
            data.range(of: secret) == nil && data.range(of: Data(token.utf8)) == nil
        }, "offline state keeps credentials out of plain storage")
    }
    #endif

    @MainActor
    private static func verifyPasswords(in dir: URL, key: VaultMasterKey) async throws {
        final class MemoryVault {
            var contents: Data?
            var fail = false
            var vault: RDPPasswordVault {
                RDPPasswordVault(load: { self.contents }, persist: { data in
                    if self.fail { throw RDPStoreError.storage }
                    self.contents = data
                })
            }
        }

        let left = MemoryVault(), right = MemoryVault(), cloud = MemoryRDPCloud()
        let aFile = dir.appendingPathComponent("secure-a/library.json")
        let bFile = dir.appendingPathComponent("secure-b/library.json")
        let a = RDPProfileStore(file: aFile, vault: left.vault)
        let b = RDPProfileStore(file: bFile, vault: right.vault)
        let owner = RDPSync.scope(project: "demo", uid: "a")
        let first = Data("  isolated-測試-1  ".utf8), last = Data("fixture-2".utf8)
        let peer = String(repeating: "a", count: 64)
        let other = String(repeating: "b", count: 64)
        let card = RDPProfile(name: "Desk", hostname: "example.invalid", account: "LAB\\user")
        func sync(_ store: RDPProfileStore) async throws -> RDPSync.Result {
            try await RDPSync.perform(store: store, project: "demo", uid: "a", token: "fixture",
                                      key: key, device: UUID(), backend: cloud, validate: {})
        }
        func password(_ store: RDPProfileStore, _ index: Int = 0, _ hash: String? = nil) throws -> Data? {
            try store.loginPassword(store.selections[index], peer: hash ?? peer, reviewed: true)
        }
        func change(_ store: RDPProfileStore, _ data: Data?, remove: Bool = false) throws {
            try store.save(store.selections[0].profile, replacing: store.selections[0],
                           generation: store.generation, password: data, removePassword: remove)
        }
        rejects("no secret without an account") {
            try a.save(.init(hostname: "example.invalid"), replacing: nil, generation: a.generation, password: first)
        }
        try a.save(card, replacing: nil, generation: a.generation, password: first)
        let plan = try a.prepareSetupMerge(owner: owner)
        let reloaded = RDPProfileStore(file: aFile, vault: left.vault)
        check(try password(reloaded) == first, "pre-login save survives restart, Unicode and whitespace")
        check(try password(a, 0, other) == nil, "changed leaf cannot automatically use a stored password")
        check(try Data(contentsOf: aFile).range(of: first) == nil, "no secret in ordinary profile")
        let old = a.selections[0]
        try change(a, last)
        rejects("password-only edit invalidates a pending connection") { _ = try a.current(old) }
        rejects("setup review includes password revision") { try a.applySetupMerge(plan, owner: owner) }
        try change(a, first)
        try a.applySetupMerge(a.prepareSetupMerge(owner: owner), owner: owner)
        a.bind(owner, enabled: true)
        b.bind(owner, enabled: true)
        check(try password(a) == first && left.vault.read().count == 1, "approved local adoption moves one binding")
        check(try await sync(a) == .completed && cloud.reads == 1, "one collection fetch per sync round")
        let wire = cloud.items[card.id]!.record
        let serialized = try JSONEncoder().encode(wire)
        check(serialized.range(of: first) == nil && serialized.range(of: Data(first.base64EncodedString().utf8)) == nil,
              "wire contains no clear or base64 password")
        let wrong = try VaultMasterKey(rawRepresentation: Data(repeating: 4, count: 32), version: 1)
        rejects("credential rejects wrong key") { _ = try RDPSync.decode(wire, owner: owner, key: wrong) }
        rejects("credential rejects wrong partition") { _ = try RDPSync.decode(wire, owner: other, key: key) }
        check(try await sync(b) == .completed, "password delivered to a second device")
        rejects("fresh target requires review") {
            _ = try b.loginPassword(b.selections[0], peer: peer, reviewed: false)
        }
        check(try password(b, 0, other) == first, "peer trust is device-local")
        try b.rejectPassword(b.selections[0])
        check(try password(b, 0, other) == nil && password(a) == first, "rejection suppresses reuse locally only")
        try change(a, nil)
        check(try password(a) == first, "empty edit preserves")
        left.fail = true
        rejects("locked vault cannot publish") { try change(a, last) }
        left.fail = false
        let broken = RDPProfileStore(file: aFile, vault: left.vault) { _, _ in throw RDPStoreError.storage }
        broken.bind(owner, enabled: true)
        rejects("profile write failure restores old credential") { try change(broken, last) }
        check(try password(a) == first && left.vault.read().count == 1, "rollback verified")
        try change(a, last)
        cloud.loseResponse = true
        do { _ = try await sync(a); check(false, "lost acknowledgement") }
        catch { check(a.partition.entries[0].pending, "lost response retains pending secret") }
        check(try await sync(a) == .completed, "readback converges after lost response")
        check(try await sync(b) == .completed && password(b, 0, other) == last, "changed password enables new version")
        var forged = try RDPSync.decode(cloud.items[card.id]!.record, owner: owner, key: key)
        forged.password = first
        rejects("same ID cannot substitute secret") { try b.merge([forged], generation: b.generation, owner: owner) }
        try change(b, first)
        try change(a, Data("other".utf8))
        _ = try await sync(a)
        check(try await sync(b) == .conflicts && b.conflicts.count == 1, "concurrent password changes conflict")
        rejects("conflicts never autofill") { _ = try password(b) }
        try b.resolve(b.conflicts[0], generation: b.generation, choice: .both)
        check(try password(b, 0, other) == Data("other".utf8) && password(b, 1, other) == first, "keep both creates separate bindings")
        _ = try await sync(b)
        _ = try await sync(a)
        try change(b, nil, remove: true)
        _ = try await sync(b)
        check(try await sync(a) == .completed && password(a) == nil && password(a, 1) == first,
              "explicit removal syncs without clearing a sibling")
        let previous = a.selections[1]
        var changed = previous.profile
        changed.port = 3390
        try a.save(changed, replacing: previous, generation: a.generation)
        check(try password(a, 1) == nil, "port changes detach")
        _ = try await sync(a)
        _ = try await sync(b)
        check(try password(b, 1) == nil && b.current(b.selections[1]).confirmTarget, "remote target change needs review")
        try change(a, first)
        let selected = a.selections[0]
        a.bind(other, enabled: true)
        rejects("account switch revokes pending credential access") {
            _ = try a.loginPassword(selected, peer: peer, reviewed: true)
        }
        try a.save(card, replacing: nil, generation: a.generation)
        check(try password(a) == nil, "same UUID in another account remains isolated")
        a.bind(owner, enabled: true)
        try a.delete(a.selections[0])
        check(try left.vault.read().isEmpty, "delete prunes the matching local credential")
        _ = try await sync(a)
        check(try await sync(b) == .completed && right.vault.read().isEmpty, "delete propagates without resurrecting a secret")
    }

    @MainActor
    private static func verifySetupAndScheduling(in dir: URL, key: VaultMasterKey) async throws {
        let suite = "rdp-tests-" + UUID().uuidString
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        let settings = SyncSettingsStore(defaults: defaults)
        let project = "demo-myterm", uid = "owner", device = UUID()
        let owner = RDPSync.scope(project: project, uid: uid)
        let other = RDPSync.scope(project: project, uid: "other")
        let cloud = MemoryRDPCloud()
        let file = dir.appendingPathComponent("activation/profiles.json")
        let a = RDPProfileStore(file: file)
        let b = RDPProfileStore(file: dir.appendingPathComponent("peer/profiles.json"))
        func sync(_ store: RDPProfileStore) async throws -> SyncAttemptOutcome {
            try await RDPSync.perform(store: store, project: project, uid: uid, token: "fixture",
                key: key, device: device, backend: cloud, validate: {}).outcome
        }

        let local = RDPProfile(name: "Before sign-in", hostname: "empty.invalid")
        try a.save(local, replacing: nil, generation: a.generation)
        settings.setContext(availability: .ready, ownerUID: uid)
        a.bind(owner, enabled: false)
        let cancelled = try a.prepareSetupMerge(owner: owner)
        check(cancelled.profiles == [local] && a.scope == "local" && !settings.metadataSyncEnabled,
              "preparing or cancelling setup does not move the local host")
        let additional = RDPProfile(hostname: "second.invalid", account: "test")
        try a.save(additional, replacing: nil, generation: a.generation)
        rejects("never include a new card added during review") { try a.applySetupMerge(cancelled, owner: owner) }
        let plan = try a.prepareSetupMerge(owner: owner)
        rejects("confirmation is destination specific") { try a.applySetupMerge(plan, owner: other) }
        settings.setContext(availability: .ready, ownerUID: "other")
        rejects("a different account cannot finish activation") {
            try settings.enableAfterMerge(ownerUID: uid) { try a.applySetupMerge(plan, owner: owner) }
        }
        check(a.selections.count == 2 && !settings.metadataSyncEnabled, "rejected merge retains local data")
        settings.setContext(availability: .ready, ownerUID: uid)
        let failed = RDPProfileStore(file: file) { _, _ in throw RDPStoreError.storage }
        let failedPlan = try failed.prepareSetupMerge(owner: owner)
        rejects("failed local write prevents activation") {
            try settings.enableAfterMerge(ownerUID: uid) { try failed.applySetupMerge(failedPlan, owner: owner) }
        }
        check(!settings.metadataSyncEnabled && RDPProfileStore(file: file).selections.count == 2,
              "write failure leaves both local cards intact on disk")
        try settings.enableAfterMerge(ownerUID: uid) { try a.applySetupMerge(plan, owner: owner) }
        a.bind(owner, enabled: true)
        check(settings.metadataSyncEnabled && a.unbound.isEmpty && a.selections.count == 2 && cloud.items.isEmpty,
              "one reviewed batch staged before first automatic round")
        rejects("cannot replay accepted merge") { try a.applySetupMerge(plan, owner: owner) }
        check(try await sync(a) == .completed && cloud.items.count == 2, "initial encrypted exchange")
        b.bind(owner, enabled: true)
        check(try await sync(b) == .completed && b.selections.contains { $0.profile == local },
              "profile with empty Windows username arrives on peer")
        a.bind(other, enabled: true)
        check(a.selections.isEmpty && a.unbound.isEmpty, "new account cannot claim already merged profiles")
        a.bind(nil, enabled: false)
        check(a.selections.isEmpty, "sign-out leaves no second copy of the transferred profiles")

        let privateCard = RDPProfile(hostname: "unassigned.invalid")
        try a.save(privateCard, replacing: nil, generation: a.generation)
        a.bind(owner, enabled: true)
        check(a.unbound == [privateCard] && a.selections.count == 2, "restoring an enabled account is not consent")
        let journal = SyncDiagnosticsJournal(file: dir.appendingPathComponent("rounds/events.json"))
        let scheduler = AutomaticSyncCoordinator(defaults: defaults, timing: .init(debounce: 0.001), journal: journal)
        var metadataCalls = 0, simulateOffline = false
        var triggers: [AutomaticSyncTrigger] = []
        scheduler.configure(context: { .init(scope: owner, enabled: settings.metadataSyncEnabled) },
            prepare: {}, metadata: { _ in metadataCalls += 1; return .completed },
            logs: { _ in .completed }, snippets: { _ in .completed }, bookmarks: { _ in .completed },
            rdp: { trigger in
                triggers.append(trigger)
                if simulateOffline { return .failure(URLError(.notConnectedToInternet)) }
                do { return try await sync(a) } catch { return .failure(error) }
            })
        func request(_ trigger: AutomaticSyncTrigger) async throws {
            scheduler.request(trigger)
            for _ in 0..<1000 {
                if !scheduler.isRunning { return }
                try await Task.sleep(for: .milliseconds(5))
            }
            throw URLError(.timedOut)
        }
        try await request(.availability)
        check(scheduler.lastSuccessfulSyncAt != nil && scheduler.rdpOutcome == .completed,
              "unassigned card does not block overall success")
        let saved = a.selections[0]
        var changed = saved.profile
        changed.notes = "first change"
        try a.save(changed, replacing: saved, generation: a.generation)
        try await request(.localChange)
        check(triggers == [.availability, .localChange] && metadataCalls == 2 && cloud.items[privateCard.id] == nil,
              "local edit starts all account workers without foreground or timer")
        check(try await sync(b) == .completed && b.selections.contains { $0.profile == changed },
              "edited profile arrives without transferring unrelated local cards")
        let success = scheduler.lastSuccessfulSyncAt
        simulateOffline = true
        changed.notes = "offline edit"
        try a.save(changed, replacing: a.selections[0], generation: a.generation)
        try await request(.localChange)
        try await request(.localChange)
        check(scheduler.lastSuccessfulSyncAt == success && a.partition.entries[0].pending && triggers.count == 3,
              "real failure preserves offline edits and defers immediate retries")
        simulateOffline = false
        try await request(.periodic)
        check(try await sync(b) == .completed && b.selections.contains { $0.profile == changed } &&
              scheduler.rdpOutcome == .completed && a.unbound == [privateCard], "automatic recovery on existing schedule")
        check(RDPSync.Result.conflicts.outcome != .completed && RDPSync.Result.pending.outcome != .completed,
              "real conflicts and pending changes never count as complete")
        await journal.flush()
        a.bind(owner, enabled: false)
        let oldReview = try a.prepareSetupMerge(owner: owner)
        a.bind(other, enabled: true)
        a.bind(owner, enabled: false)
        rejects("changing accounts invalidates review even on return") { try a.applySetupMerge(oldReview, owner: owner) }
        let restored = RDPProfileStore(file: file)
        restored.bind(owner, enabled: true)
        check(restored.unbound == [privateCard] && restored.selections.count == 2, "restart preserves both scopes")
        try settings.setMetadataSyncEnabled(false)
        restored.bind(owner, enabled: false)
        let review = try restored.prepareSetupMerge(owner: owner)
        check(review.profiles == [privateCard], "existing account review only includes unassigned cards")
        try settings.enableAfterMerge(ownerUID: uid) { try restored.applySetupMerge(review, owner: owner) }
        restored.bind(owner, enabled: true)
        check(restored.unbound.isEmpty && restored.selections.count == 3 &&
              restored.partition.entries.filter(\.pending).map(\.id) == [privateCard.id],
              "reactivation preserves acknowledged cards and queues only the approved addition")
        check(try await sync(restored) == .completed && cloud.items.count == 3, "existing owner can merge on reactivation")
        restored.bind(owner, enabled: false)
        let empty = try restored.prepareSetupMerge(owner: owner)
        try restored.applySetupMerge(empty, owner: owner)
        check(empty.profiles.isEmpty && restored.selections.count == 3, "no local cards does not duplicate data")
        let collision = RDPProfileStore(file: dir.appendingPathComponent("collision/profiles.json"))
        try collision.save(local, replacing: nil, generation: collision.generation)
        collision.bind(owner, enabled: true)
        _ = try await sync(collision)
        collision.bind(owner, enabled: false)
        rejects("duplicate IDs cannot overwrite an existing card") { _ = try collision.prepareSetupMerge(owner: owner) }
        check(collision.unbound == [local] && collision.selections.count == 3, "duplicate rejection preserves both partitions")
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
        func isolatedDevice(_ name: String) -> RDPProfileStore {
            var protected: Data?
            let vault = RDPPasswordVault(load: { protected }, persist: { protected = $0 })
            return RDPProfileStore(file: root.appendingPathComponent(name + "/profiles.json"), vault: vault)
        }
        let first = isolatedDevice("emulator-a"), second = isolatedDevice("emulator-b")
        first.bind(scope, enabled: true)
        second.bind(scope, enabled: true)
        let a = UUID(), b = UUID()
        func send(_ store: RDPProfileStore) async throws {
            let result = try await RDPSync.perform(store: store, project: project, uid: uid, token: token,
                key: key, device: store === first ? a : b, backend: backend, validate: {})
            guard result == .completed else { throw RDPStoreError.conflict }
        }
        let peer = String(repeating: "d", count: 64)
        let initial = Data("  local-only-測試  ".utf8)
        try first.save(fixture, replacing: nil, generation: first.generation, password: initial)
        try await send(first)
        try await send(second)
        check(second.selections.first?.profile == fixture, "emulator A to B create")
        check(try second.loginPassword(second.selections[0], peer: peer, reviewed: true) == initial,
              "emulator A to B credential round trip")
        var edit = fixture
        edit.hostname = "updated.invalid"
        edit.account = "user@example.invalid"
        try second.save(edit, replacing: second.selections.first, generation: second.generation)
        try await send(second)
        try await send(first)
        guard let rotated = second.selections.first?.profile.logTargetGeneration else { throw RDPStoreError.changed }
        edit.logTargetGeneration = rotated
        check(first.selections.first?.profile == edit, "emulator B to A update")
        check(try first.current(first.selections[0]).confirmTarget, "emulator changed destination needs approval")
        check(try first.loginPassword(first.selections[0], peer: peer, reviewed: true) == nil,
              "emulator destination change detached password")
        let updated = Data("second-fixture".utf8)
        try second.save(edit, replacing: second.selections.first, generation: second.generation, password: updated)
        try await send(second)
        try await send(first)
        check(try first.loginPassword(first.selections[0], peer: peer, reviewed: true) == updated,
              "emulator B to A password-only edit")
        try first.save(edit, replacing: first.selections.first, generation: first.generation, removePassword: true)
        try await send(first)
        try await send(second)
        check(try second.loginPassword(second.selections[0], peer: peer, reviewed: true) == nil,
              "emulator removes secret while retaining host")
        try await verifyEmulatorLogs(first: first, second: second, session: transport,
                                     project: project, uid: uid, token: token, key: key)
        try first.delete(first.selections[0])
        try await send(first)
        try await send(second)
        check(second.selections.isEmpty && second.partition.entries.first?.revision == 5, "emulator synchronized tombstone")
    }
}
