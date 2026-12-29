import Foundation
import Combine
import Darwin

@MainActor
final class RDPProfileStore: ObservableObject {
    private struct Removal: Codable {
        let group: UUID
        let parent: UUID?
        let scope: String
    }
    private struct Library: Codable {
        var schemaVersion = 1
        var partitions: [String: RDPPartition] = [:]
        var removal: Removal?
        var lastScope: String?
    }
    #if MYTERM_RDP_P4
    let desktopHistory: RDPDesktopHistoryStore
    #endif
    private typealias Slot = RDPPasswordVault.Slot
    private typealias Secrets = RDPPasswordVault.Contents
    private let vault: RDPPasswordVault?
    private var state = Library()
    private let file: URL
    private let write: (Data, URL) throws -> Void
    // Published emits before assignment. Credential consumers must see the committed
    // partition and generation together, including on a switch to an empty account.
    let credentialSourceDidChange = PassthroughSubject<Void, Never>()
    var credentialsAvailable: Bool { loadError == nil && state.removal == nil }
    @Published private(set) var partition = RDPPartition() {
        didSet { credentialSourceDidChange.send() }
    }
    @Published private(set) var generation = UUID()
    @Published private(set) var localChanges = 0
    @Published private(set) var loadError: String?
    private(set) var scope = "local"
    @Published private(set) var syncEnabled = false
    private var resumingOfflineScope = false
    private var localProfiles: [RDPProfile] {
        state.partitions["local"]?.entries.compactMap(\.value) ?? []
    }
    var unbound: [RDPProfile] { scope == "local" ? [] : localProfiles }
    var conflicts: [RDPEntry] { partition.entries.filter(\.conflict) }
    var selections: [RDPSelection] {
        partition.entries.compactMap { entry in
            guard let profile = entry.value else { return nil }
            return RDPSelection(profile: profile, generation: generation, version: entry.version)
        }
    }

    init(file: URL = AppPaths.rdpProfilesFile,
         vault: RDPPasswordVault? = nil,
         initialScope: String? = nil,
         write: @escaping (Data, URL) throws -> Void = RDPProfileStore.writePrivate) {
        self.file = file
        self.vault = vault
        self.write = write
        #if MYTERM_RDP_P4
        desktopHistory = RDPDesktopHistoryStore(
            root: file.deletingLastPathComponent().appendingPathComponent("History", isDirectory: true)
        )
        #endif
        do {
            if FileManager.default.fileExists(atPath: file.path) {
                let attributes = try FileManager.default.attributesOfItem(atPath: file.path)
                guard attributes[.type] as? FileAttributeType == .typeRegular,
                      let size = attributes[.size] as? NSNumber, size.intValue <= 16 * 1024 * 1024 else {
                    throw RDPStoreError.storage
                }
                let loaded = try JSONDecoder().decode(Library.self, from: Data(contentsOf: file))
                try validate(loaded)
                state = loaded
                // A saved lastScope is inventory metadata, never proof of identity.
                if let initialScope, initialScope != "local", let saved = loaded.partitions[initialScope] {
                    scope = initialScope
                    partition = saved
                    resumingOfflineScope = true
                } else {
                    partition = loaded.partitions["local"] ?? .init()
                }
            }
            #if MYTERM_RDP_P4
            desktopHistory.bind(scope, partition: partition, knownScopes: Set(state.partitions.keys))
            #endif
        } catch { loadError = RDPStoreError.storage.localizedDescription }
    }

    func bind(_ account: String?, enabled: Bool, recovering: Bool = false) {
        // Signing in alone must not turn a new local card into a future upload.
        // Existing account partitions remain editable while sync is paused.
        let allowed = !recovering && enabled && account != nil
        let next = account.flatMap { allowed || state.partitions[$0] != nil ? $0 : nil } ?? "local"
        // This generation has never run a cloud worker. Promoting the same owner
        // must not cancel a pending connection, an edit, or a protected selection.
        let resumed = resumingOfflineScope && !recovering && next == scope
        resumingOfflineScope = recovering && next != "local"
        guard next != scope || syncEnabled != allowed else { return }
        if resumed && allowed && !syncEnabled {
            syncEnabled = true
            return
        }
        scope = next
        syncEnabled = allowed
        generation = UUID()
        partition = state.partitions[next] ?? .init()
        #if MYTERM_RDP_P4
        if loadError == nil { desktopHistory.bind(next, partition: partition) }
        #endif
    }

    func validateSync(_ expected: UUID, owner: String) throws {
        guard loadError == nil, state.removal == nil else { throw RDPStoreError.storage }
        guard syncEnabled, scope == owner, generation == expected else { throw RDPStoreError.changed }
    }

    func current(_ selection: RDPSelection) throws -> RDPEntry {
        guard loadError == nil, state.removal == nil else { throw RDPStoreError.storage }
        guard generation == selection.generation,
              let entry = partition.entries.first(where: { $0.id == selection.id }),
              entry.version == selection.version, entry.value == selection.profile else { throw RDPStoreError.changed }
        guard !entry.conflict else { throw RDPStoreError.conflict }
        return entry
    }

    func save(_ profile: RDPProfile, replacing original: RDPSelection?, generation expected: UUID,
              password: Data? = nil, removePassword: Bool = false) throws {
        guard generation == expected, password == nil || !removePassword else { throw RDPStoreError.changed }
        var value = try profile.validated()
        var next = partition
        var row: RDPEntry
        if let original {
            row = try current(original)
            value.logTargetGeneration = original.profile.sameTarget(as: value)
                ? original.profile.logTargetGeneration : UUID()
            guard value.id == original.id else { throw RDPStoreError.changed }
        } else {
            guard !next.entries.contains(where: { $0.id == value.id }) else { throw RDPStoreError.changed }
            #if MYTERM_RDP_P4
            // A deleted local card can be recreated with the same UUID. Never
            // let a historical success promote that replacement on rebind.
            if desktopHistory.index.records.contains(where: { $0.cardID == value.id }) {
                value.logTargetGeneration = UUID()
            }
            #endif
            row = RDPEntry(id: value.id)
        }
        if row.value == value && password == nil && !removePassword { return }
        var additions = Secrets()
        if removePassword || row.value?.sameTarget(as: value) != true { row.passwordID = nil }
        if let password {
            let revision = UUID()
            try RDPRemoteValue(id: value.id, value: value, revision: 1, passwordID: revision,
                               password: password).validatePassword()
            guard let slot = Slot(scope, value, revision) else { throw RDPStoreError.invalid }
            additions[slot] = .init(bytes: password)
            row.passwordID = revision
        }
        row.value = value
        row.version = UUID()
        if let i = next.entries.firstIndex(where: { $0.id == value.id }) { next.entries[i] = row }
        else { next.entries.append(row) }
        try update(next, additions: additions)
    }

    func outbound(_ entry: RDPEntry) throws -> RDPRemoteValue {
        guard !entry.conflict, partition.entries.contains(entry) else { throw RDPStoreError.changed }
        var result = RDPRemoteValue(id: entry.id, value: entry.value, revision: entry.revision + 1,
                                    passwordID: entry.passwordID)
        if let slot = Slot(scope, entry.value, entry.passwordID) {
            guard let saved = try vault?.read()[slot] else { throw RDPStoreError.storage }
            result.password = saved.bytes
        }
        try result.validatePassword()
        return result
    }

    /// Prepare a read-only lookup after page authorization. Capture only the
    /// immutable slot and the vault. No login, peer binding or rejection reset.
    func savedPasswordReader(for selected: RDPSelection, passwordID: UUID?) throws -> () throws -> Data? {
        let entry = try current(selected)
        guard entry.passwordID == passwordID else { throw RDPStoreError.changed }
        guard let passwordID else { return { nil } }
        guard let slot = Slot(scope, entry.value, passwordID), let vault else { throw RDPStoreError.storage }
        return {
            guard let item = try vault.read()[slot] else { throw RDPStoreError.storage }
            return item.bytes
        }
    }

    /// Called only for the current native request after successful TLS and target review.
    func loginPassword(_ selected: RDPSelection, peer: String, reviewed: Bool) throws -> Data? {
        let entry = try current(selected)
        guard (!entry.confirmTarget || reviewed), peer.utf8.count == 64, peer.allSatisfy({ $0.isHexDigit })
        else { throw RDPStoreError.changed }
        guard let slot = Slot(scope, entry.value, entry.passwordID) else { return nil }
        guard let vault else { throw RDPStoreError.storage }
        var items = try vault.read()
        guard var saved = items[slot] else { throw RDPStoreError.storage }
        guard !saved.rejected, saved.peer == nil || saved.peer == peer else { return nil }
        if saved.peer == nil {
            saved.peer = peer
            items[slot] = saved
            try vault.write(items)
        }
        return saved.bytes
    }

    func rejectPassword(_ selected: RDPSelection) throws {
        let entry = try current(selected)
        guard let slot = Slot(scope, entry.value, entry.passwordID), let vault else { return }
        var items = try vault.read()
        guard items[slot] != nil else { throw RDPStoreError.storage }
        items[slot]?.rejected = true
        try vault.write(items)
    }

    func delete(_ selected: RDPSelection) throws {
        let old = try current(selected)
        var next = partition
        guard let i = next.entries.firstIndex(of: old) else { throw RDPStoreError.changed }
        if scope == "local" { next.entries.remove(at: i) }
        else {
            next.entries[i].value = nil
            next.entries[i].passwordID = nil
            next.entries[i].version = UUID()
        }
        try update(next)
    }

    func confirm(_ selected: RDPSelection) throws {
        let old = try current(selected)
        var next = partition
        guard let i = next.entries.firstIndex(of: old) else { throw RDPStoreError.changed }
        next.entries[i].confirmTarget = false
        try update(next, local: false)
    }

    /// A confirmation covers one destination and exactly the local cards shown to the user.
    struct SetupMerge {
        fileprivate let owner: String
        fileprivate let generation: UUID
        let profiles: [RDPProfile]
        fileprivate let snapshot: RDPPartition?
    }

    func prepareSetupMerge(owner: String) throws -> SetupMerge {
        guard !syncEnabled, owner != "local", scope == "local" || scope == owner else {
            throw RDPStoreError.changed
        }
        guard loadError == nil, state.removal == nil else { throw RDPStoreError.storage }
        let plan = SetupMerge(owner: owner, generation: generation, profiles: localProfiles, snapshot: state.partitions["local"])
        if !plan.profiles.isEmpty { _ = try mergingLocal(plan.profiles, into: owner) }
        return plan
    }

    func validateSetupMerge(_ plan: SetupMerge, owner: String) throws {
        guard !syncEnabled, owner == plan.owner, generation == plan.generation,
              localProfiles == plan.profiles, plan.snapshot == state.partitions["local"] else { throw RDPStoreError.changed }
        guard loadError == nil, state.removal == nil else { throw RDPStoreError.storage }
    }

    /// Called only at the end of verified setup, before enabling the normal sync workers.
    func applySetupMerge(_ plan: SetupMerge, owner: String) throws {
        try validateSetupMerge(plan, owner: owner)
        guard !plan.profiles.isEmpty else { return }
        try moveLocal(plan.profiles, into: owner, local: false)
    }

    func adoptLocal(_ profiles: [RDPProfile], generation expected: UUID) throws {
        guard syncEnabled, generation == expected, profiles == unbound, !profiles.isEmpty else { throw RDPStoreError.changed }
        try moveLocal(profiles, into: scope, local: true)
    }

    private func moveLocal(_ profiles: [RDPProfile], into owner: String, local: Bool) throws {
        let next = try mergingLocal(profiles, into: owner)
        var additions = Secrets()
        for row in state.partitions["local"]?.entries ?? [] {
            if let old = Slot("local", row.value, row.passwordID),
               let moved = Slot(owner, row.value, row.passwordID) {
                guard let item = try vault?.read()[old] else { throw RDPStoreError.storage }
                additions[moved] = item
            }
        }
        try commit(next, local: local, additions: additions)
    }

    private func mergingLocal(_ profiles: [RDPProfile], into owner: String) throws -> Library {
        guard state.removal == nil else { throw RDPStoreError.storage }
        var next = state
        var target = state.partitions[owner] ?? RDPPartition()
        let ids = Set(target.entries.map(\.id))
        for profile in profiles {
            guard !ids.contains(profile.id) else { throw RDPStoreError.conflict }
            let saved = state.partitions["local"]?.entries.first { $0.id == profile.id }
            target.entries.append(.init(id: profile.id, value: profile, passwordID: saved?.passwordID))
        }
        next.partitions["local"] = nil
        next.partitions[owner] = target
        next.lastScope = owner
        try validate(next)
        return next
    }

    func resolve(_ entry: RDPEntry, generation expected: UUID, choice: RDPResolution) throws {
        guard expected == generation else { throw RDPStoreError.changed }
        var next = partition
        try next.resolve(entry, choice: choice)
        var additions = Secrets()
        if next.entries.count > partition.entries.count, let copy = next.entries.last,
           let old = Slot(scope, entry.value, entry.passwordID),
           let moved = Slot(scope, copy.value, copy.passwordID) {
            guard let item = try vault?.read()[old] else { throw RDPStoreError.storage }
            additions[moved] = item
        }
        try update(next, additions: additions)
    }

    func merge(_ values: [RDPRemoteValue], generation expected: UUID, owner: String) throws {
        try validateSync(expected, owner: owner)
        let next = try partition.merging(values)
        var additions = Secrets()
        for value in values {
            if let slot = Slot(owner, value.value, value.passwordID), let data = value.password {
                additions[slot] = .init(bytes: data)
            }
        }
        try update(next, local: false, additions: additions)
    }

    func acknowledge(_ sent: RDPRemoteValue, generation expected: UUID, owner: String) throws {
        try validateSync(expected, owner: owner)
        var next = partition
        guard let i = next.entries.firstIndex(where: { $0.id == sent.id }),
              next.entries[i].revision + 1 == sent.revision else { throw RDPStoreError.changed }
        next.entries[i].baseline = sent.value
        next.entries[i].baselinePasswordID = sent.passwordID
        next.entries[i].revision = sent.revision
        try update(next, local: false)
    }

    // Persist intent before mutating hosts.json. Recovery checks the authoritative
    // group list and only promotes direct members when deletion actually committed.
    func deleteGroup(id: UUID, parent: UUID?, remove: () throws -> Void) throws {
        guard state.removal == nil, loadError == nil else { throw RDPStoreError.storage }
        guard partition.entries.contains(where: { $0.value?.groupID == id }) else { return try remove() }
        var next = state
        next.removal = Removal(group: id, parent: parent, scope: scope)
        try commit(next, local: false)
        do { try remove() }
        catch {
            try finishGroupRemoval(contains: { _ in true })
            throw error
        }
        try finishGroupRemoval(contains: { _ in false })
    }

    func finishGroupRemoval(contains: (UUID) -> Bool) throws {
        guard let intent = state.removal else { return }
        var next = state
        let deleted = !contains(intent.group)
        if deleted, var part = next.partitions[intent.scope] {
            for i in part.entries.indices where part.entries[i].value?.groupID == intent.group {
                part.entries[i].value?.groupID = intent.parent
                part.entries[i].version = UUID()
            }
            next.partitions[intent.scope] = part
        }
        next.removal = nil
        try commit(next, local: deleted)
    }

    private func update(_ part: RDPPartition, local: Bool = true, additions: Secrets = [:]) throws {
        guard state.removal == nil else { throw RDPStoreError.storage }
        if partition == part && state.lastScope == scope {
            // Even a repeated revision must have identical authenticated content.
            if !additions.isEmpty {
                guard let items = try vault?.read() else { throw RDPStoreError.storage }
                let live = slots(state)
                for (slot, item) in additions where live.contains(slot) {
                    guard items[slot]?.bytes == item.bytes else { throw RDPStoreError.invalid }
                }
            }
            return
        }
        var next = state
        next.partitions[scope] = part
        try commit(next, local: local, additions: additions)
    }

    private func validate(_ library: Library) throws {
        guard (1...2).contains(library.schemaVersion), library.partitions.count <= 32,
              library.lastScope.map({ library.partitions[$0] != nil }) ?? true,
              library.removal.map({ library.partitions[$0.scope] != nil }) ?? true else { throw RDPStoreError.invalid }
        for (key, part) in library.partitions {
            guard key == "local" || (key.count == 64 && key.allSatisfy(\.isHexDigit)) else { throw RDPStoreError.invalid }
            try part.validate()
        }
    }

    private func slots(_ library: Library) -> Set<Slot> {
        var result = Set<Slot>()
        for (owner, part) in library.partitions {
            for entry in part.entries {
                if let live = Slot(owner, entry.value, entry.passwordID) { result.insert(live) }
                if entry.conflict, let cloud = Slot(owner, entry.baseline, entry.baselinePasswordID) {
                    result.insert(cloud)
                }
            }
        }
        return result
    }

    private func commit(_ library: Library, local: Bool, additions: Secrets = [:]) throws {
        guard loadError == nil else { throw RDPStoreError.storage }
        var next = library
        if next.partitions[scope] != nil { next.lastScope = scope }
        let needsPasswordSupport = next.partitions.values.contains { part in
            part.entries.contains { $0.passwordID != nil || $0.baselinePasswordID != nil }
        }
        next.schemaVersion = needsPasswordSupport ? 2 : 1
        try validate(next)
        let data = try JSONEncoder().encode(next)
        guard data.count <= 16 * 1024 * 1024 else { throw RDPStoreError.capacity }
        let old = slots(state), new = slots(next)
        var published = false
        do {
            let publish = {
                try self.write(data, self.file)
                published = true
            }
            if old != new || !additions.isEmpty {
                guard let vault else { throw RDPStoreError.storage }
                try vault.commit(old: old, new: new, additions: additions, publish: publish)
            } else { try publish() }
        } catch {
            // If cleanup failed after the atomic rename, never resume using stale references.
            if published {
                loadError = RDPStoreError.storage.localizedDescription
                generation = UUID()
                credentialSourceDidChange.send()
            }
            throw RDPStoreError.storage
        }
        #if MYTERM_RDP_P4
        desktopHistory.reconcile(previous: partition, current: next.partitions[scope] ?? .init())
        #endif
        state = next
        partition = state.partitions[scope] ?? .init()
        if local { localChanges += 1 }
    }

    nonisolated static func writePrivate(_ data: Data, _ file: URL) throws {
        let manager = FileManager.default
        let parent = file.deletingLastPathComponent()
        try manager.createDirectory(at: parent, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let info = try manager.attributesOfItem(atPath: parent.path)
        guard info[.type] as? FileAttributeType == .typeDirectory,
              (info[.ownerAccountID] as? NSNumber)?.uint32Value == geteuid() else { throw RDPStoreError.storage }
        try manager.setAttributes([.posixPermissions: 0o700], ofItemAtPath: parent.path)
        let tmp = parent.appendingPathComponent(".rdp-\(UUID().uuidString)")
        let fd = open(tmp.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw RDPStoreError.storage }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close(); try? manager.removeItem(at: tmp) }
        try handle.write(contentsOf: data)
        try handle.synchronize()
        try handle.close()
        guard rename(tmp.path, file.path) == 0 else { throw RDPStoreError.storage }
    }
}
