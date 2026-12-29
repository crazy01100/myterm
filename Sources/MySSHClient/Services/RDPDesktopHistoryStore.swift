#if MYTERM_RDP_P4
import AppKit
import Combine
import Darwin

/// The current partition is the only one visible to the UI. Persistence is
/// independent of both the RDP card document and the synced SSH audit store.
@MainActor
final class RDPDesktopHistoryStore: ObservableObject {
    typealias Writer = @Sendable (Data, URL) throws -> Void
    @Published private(set) var index = RDPDesktopIndex()
    @Published private(set) var error: String?
    private let root: URL
    private let writer: Writer
    private let clock: () -> Date
    private let io = DispatchQueue(label: "tw.local.MyTerm.desktop-history", qos: .utility)
    private var revision: UInt64 = 0
    private var savedRevision: UInt64 = 0
    private(set) var localFinals: UInt64 = 0
    let didFinalize = PassthroughSubject<Void, Never>()
    var sourceProvider: (() -> ConnectionLogSource)?
    private var scope: String?
    private var knownScopes: Set<String> = ["local"]
    private var lastSweep: Date?
    private var writable = false
    private var events = Set<AnyCancellable>()

    init(root: URL, clock: @escaping () -> Date = Date.init,
         write: @escaping Writer = { try RDPProfileStore.writePrivate($0, $1) }) {
        self.root = root.standardizedFileURL
        self.writer = write
        self.clock = clock
        NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)
            .sink { [weak self] _ in self?.maintain() }.store(in: &events)
        Timer.publish(every: 3600, on: .main, in: .common).autoconnect()
            .sink { [weak self] _ in self?.maintain() }.store(in: &events)
    }

    private func location(_ id: String) throws -> URL {
        guard id == "local" || (id.utf8.count == 64 && id.allSatisfy(\.isHexDigit)) else {
            throw RDPStoreError.invalid
        }
        return root.appendingPathComponent(id + ".json")
    }

    private nonisolated static func check(_ url: URL) throws {
        let directory = url.deletingLastPathComponent()
        guard directory.resolvingSymlinksInPath().path == directory.path else { throw RDPStoreError.storage }
        var st = stat()
        if lstat(directory.path, &st) == 0 {
            guard st.st_mode & S_IFMT == S_IFDIR, st.st_uid == geteuid(), st.st_mode & 0o077 == 0
            else { throw RDPStoreError.storage }
        } else if errno != ENOENT { throw RDPStoreError.storage }
        if lstat(url.path, &st) == 0 {
            guard st.st_mode & S_IFMT == S_IFREG, st.st_uid == geteuid(), st.st_nlink == 1,
                  st.st_mode & 0o077 == 0, st.st_size <= 2_097_152 else { throw RDPStoreError.storage }
        } else if errno != ENOENT { throw RDPStoreError.storage }
    }

    private nonisolated static func load(_ file: URL) throws -> RDPDesktopIndex {
        try check(file)
        let fd = open(file.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else {
            if errno == ENOENT { return RDPDesktopIndex() }
            throw RDPStoreError.storage
        }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        var st = stat()
        guard fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG, st.st_uid == geteuid(),
              st.st_nlink == 1, st.st_mode & 0o077 == 0, st.st_size <= 2_097_152,
              let data = try handle.read(upToCount: 2_097_153), data.count == st.st_size
        else { throw RDPStoreError.storage }
        let value = try JSONDecoder().decode(RDPDesktopIndex.self, from: data)
        guard value.valid else { throw RDPStoreError.invalid }
        return value
    }

    func bind(_ id: String, partition: RDPPartition, knownScopes: Set<String> = []) {
        self.knownScopes.formUnion(knownScopes)
        guard scope != id else { return }
        flush()
        revision &+= 1
        scope = id
        writable = false
        index = RDPDesktopIndex()
        error = nil
        do {
            let file = try location(id)
            self.knownScopes.insert(id)
            let stored = try Self.load(file)
            var next = stored
            next.recover()
            next.prune(at: clock())
            next.reconcile(previous: nil, current: partition, now: clock(), replay: id != "local")
            writable = true
            index = next
            savedRevision = revision
            if next != stored { persist() }
        } catch {
            self.error = "無法讀取本機 RDP 紀錄，原始檔已保留。本次變更僅留在記憶體。"
        }
        sweepInactiveIfDue()
    }

    func begin(_ id: UUID, card: UUID, profile: RDPProfile? = nil) {
        let device = sourceProvider?()
        update { $0.begin(id, card: card, at: $1, profile: profile, source: device) }
    }
    func ready(_ id: UUID) { update { index, _ in index.ready(id) } }
    func login(_ id: UUID, card: RDPSelection) {
        update { $0.login(id, card: card, at: $1) }
    }
    func end(_ id: UUID, _ reason: RDPDesktopRecord.Reason) {
        guard index.records.contains(where: { $0.id == id && $0.state.ongoing }) else { return }
        update { $0.end(id, reason, at: $1) }
        localFinals &+= 1
        if scope != "local" { didFinalize.send() }
    }
    func requireScope(_ expected: String) throws {
        guard scope == expected, expected != "local", writable else { throw RDPStoreError.storage }
    }

    /// Serialize with the normal event writer. Wait for the actual save before
    /// publishing a sync success. A new event while waiting leaves the round pending.
    func mergeForSync(_ records: [RDPDesktopRecord], partition: RDPPartition, owner: String,
                      reference: Date) async throws {
        try requireScope(owner)
        let file = try location(owner)
        var merged = index
        try merged.mergeFinal(records, partition: partition, now: reference)
        guard merged.valid else { throw RDPStoreError.invalid }
        guard merged != index || savedRevision != revision else { return }
        let snapshot = merged
        if snapshot != index { index = snapshot }
        revision &+= 1
        let turn = revision
        let write = writer
        do {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                io.async {
                    do {
                        try Self.save(snapshot, file: file, write: write)
                        continuation.resume()
                    } catch { continuation.resume(throwing: error) }
                }
            }
            try requireScope(owner)
            guard turn == revision else { throw RDPStoreError.changed }
            savedRevision = turn
            self.error = nil
        } catch {
            if scope == owner && turn == revision { self.error = "本機 RDP 紀錄未能儲存。" }
            throw error
        }
    }

    func reconcile(previous: RDPPartition, current: RDPPartition) {
        update { index, now in index.reconcile(previous: previous, current: current, now: now, replay: scope != "local") }
    }
    func maintain() {
        update { _, _ in }
        sweepInactiveIfDue()
    }
    func flush() { io.sync {} }

    // Only visit known local files. A subsequent bind drains this same queue
    // before reading its partition, so stale maintenance cannot replace a new login.
    private func sweepInactiveIfDue() {
        let now = clock()
        guard let scope, lastSweep.map({ now.timeIntervalSince($0) >= 3600 }) ?? true else { return }
        lastSweep = now
        let files = knownScopes.compactMap { key in
            key.lowercased() == scope.lowercased() ? nil : try? location(key)
        }
        let write = writer
        io.async {
            for file in files {
                do {
                    let stored = try Self.load(file)
                    var next = stored
                    next.recover()
                    next.prune(at: now)
                    if stored != next { try Self.save(next, file: file, write: write) }
                } catch {
                    // Keep unreadable files intact. Binding that partition reports its own error.
                    continue
                }
            }
        }
    }

    private nonisolated static func save(_ index: RDPDesktopIndex, file: URL, write: Writer) throws {
        guard index.valid else { throw RDPStoreError.invalid }
        let bytes = try JSONEncoder().encode(index)
        guard bytes.count <= 2_097_152 else { throw RDPStoreError.capacity }
        try check(file)
        try write(bytes, file)
    }

    private func update(_ body: (inout RDPDesktopIndex, Date) -> Void) {
        guard scope != nil else { return }
        var next = index
        let now = clock()
        body(&next, now)
        next.prune(at: now)
        guard next != index else { return }
        index = next
        persist()
    }

    private func persist() {
        guard writable, let scope, let file = try? location(scope) else { return }
        revision &+= 1
        let turn = revision
        let snapshot = index
        let write = writer
        io.async { [weak self] in
            let message: String?
            do {
                try Self.save(snapshot, file: file, write: write)
                message = nil
            } catch {
                message = "本機 RDP 紀錄未能儲存，重新開啟後可能無法保留。"
            }
            DispatchQueue.main.async {
                guard let self, self.revision == turn, self.scope == scope else { return }
                if message == nil { self.savedRevision = turn }
                self.error = message
            }
        }
    }
}
#endif
