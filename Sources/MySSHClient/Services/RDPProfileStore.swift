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
    private var state = Library()
    private let file: URL
    private let write: (Data, URL) throws -> Void
    @Published private(set) var partition = RDPPartition()
    @Published private(set) var generation = UUID()
    @Published private(set) var localChanges = 0
    @Published private(set) var loadError: String?
    private(set) var scope = "local"
    private(set) var syncEnabled = false
    var unbound: [RDPProfile] {
        guard scope != "local" else { return [] }
        return state.partitions["local"]?.entries.compactMap(\.value) ?? []
    }
    var conflicts: [RDPEntry] { partition.entries.filter(\.conflict) }
    var selections: [RDPSelection] {
        partition.entries.compactMap { entry in
            guard let profile = entry.value else { return nil }
            return RDPSelection(profile: profile, generation: generation, version: entry.version)
        }
    }

    init(file: URL = AppPaths.rdpProfilesFile,
         write: @escaping (Data, URL) throws -> Void = RDPProfileStore.writePrivate) {
        self.file = file
        self.write = write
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
                partition = loaded.partitions["local"] ?? .init()
            }
        } catch { loadError = RDPStoreError.storage.localizedDescription }
    }

    func bind(_ account: String?, enabled: Bool, recovering: Bool = false) {
        // Signing in alone must not turn a new local card into a future upload.
        // Existing account partitions remain editable while sync is paused.
        let bound = account.flatMap { enabled || state.partitions[$0] != nil ? $0 : nil }
        let next = bound ?? (recovering && scope != "local" ? scope : "local")
        let allowed = enabled && account != nil
        guard next != scope || syncEnabled != allowed else { return }
        scope = next
        syncEnabled = allowed
        generation = UUID()
        partition = state.partitions[next] ?? .init()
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

    func save(_ profile: RDPProfile, replacing original: RDPSelection?, generation expected: UUID) throws {
        guard generation == expected else { throw RDPStoreError.changed }
        let value = try profile.validated()
        var next = partition
        if let original {
            let old = try current(original)
            guard value.id == original.id, let i = next.entries.firstIndex(of: old) else { throw RDPStoreError.changed }
            if old.value == value { return }
            next.entries[i].value = value
            next.entries[i].version = UUID()
        } else {
            guard !next.entries.contains(where: { $0.id == value.id }) else { throw RDPStoreError.changed }
            next.entries.append(.init(id: value.id, value: value))
        }
        try update(next)
    }

    func delete(_ selected: RDPSelection) throws {
        let old = try current(selected)
        var next = partition
        guard let i = next.entries.firstIndex(of: old) else { throw RDPStoreError.changed }
        if scope == "local" { next.entries.remove(at: i) }
        else {
            next.entries[i].value = nil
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

    func adoptLocal(_ profiles: [RDPProfile], generation expected: UUID) throws {
        guard syncEnabled, generation == expected, profiles == unbound, !profiles.isEmpty else { throw RDPStoreError.changed }
        var next = state
        var target = partition
        let ids = Set(target.entries.map(\.id))
        for profile in profiles {
            guard !ids.contains(profile.id) else { throw RDPStoreError.conflict }
            target.entries.append(.init(id: profile.id, value: profile))
        }
        next.partitions["local"] = nil
        next.partitions[scope] = target
        try commit(next, local: true)
    }

    func resolve(_ entry: RDPEntry, generation expected: UUID, choice: RDPResolution) throws {
        guard expected == generation else { throw RDPStoreError.changed }
        var next = partition
        try next.resolve(entry, choice: choice)
        try update(next)
    }

    func merge(_ values: [RDPRemoteValue], generation expected: UUID, owner: String) throws {
        try validateSync(expected, owner: owner)
        try update(partition.merging(values), local: false)
    }

    func acknowledge(_ sent: RDPRemoteValue, generation expected: UUID, owner: String) throws {
        try validateSync(expected, owner: owner)
        var next = partition
        guard let i = next.entries.firstIndex(where: { $0.id == sent.id }),
              next.entries[i].revision + 1 == sent.revision else { throw RDPStoreError.changed }
        next.entries[i].baseline = sent.value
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

    private func update(_ part: RDPPartition, local: Bool = true) throws {
        guard state.removal == nil else { throw RDPStoreError.storage }
        guard partition != part || state.lastScope != scope else { return }
        var next = state
        next.partitions[scope] = part
        try commit(next, local: local)
    }

    private func validate(_ library: Library) throws {
        guard library.schemaVersion == 1, library.partitions.count <= 32,
              library.lastScope.map({ library.partitions[$0] != nil }) ?? true,
              library.removal.map({ library.partitions[$0.scope] != nil }) ?? true else { throw RDPStoreError.invalid }
        for (key, part) in library.partitions {
            guard key == "local" || (key.count == 64 && key.allSatisfy(\.isHexDigit)) else { throw RDPStoreError.invalid }
            try part.validate()
        }
    }

    private func commit(_ library: Library, local: Bool) throws {
        guard loadError == nil else { throw RDPStoreError.storage }
        var next = library
        if next.partitions[scope] != nil { next.lastScope = scope }
        try validate(next)
        let data = try JSONEncoder().encode(next)
        guard data.count <= 16 * 1024 * 1024 else { throw RDPStoreError.capacity }
        do { try write(data, file) } catch { throw RDPStoreError.storage }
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
