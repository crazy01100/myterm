import Darwin
import Foundation

/// Private, transient documents. The caller must keep the file available after
/// Launch Services returns, since the target may still be starting.
struct RDPHandoffFiles: Sendable {
    static let lifetime: TimeInterval = 120
    let directory: URL

    enum Failure: Error { case unsafeFolder, creation, writing }

    init(parent: URL = FileManager.default.temporaryDirectory) {
        let scope = Bundle.main.bundleIdentifier ?? "MyTerm.Tests"
        directory = parent.appendingPathComponent(scope + ".rdp-handoff", isDirectory: true)
    }

    private func privateDirectory() throws -> Int32 {
        let path = directory.path
        guard mkdir(path, 0o700) == 0 || errno == EEXIST else { throw Failure.unsafeFolder }
        let fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw Failure.unsafeFolder }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == geteuid(), info.st_mode & 0o777 == 0o700 else {
            close(fd)
            throw Failure.unsafeFolder
        }
        return fd
    }

    func create(_ request: RDPConnectionRequest) throws -> URL {
        let folder = try privateDirectory()
        defer { close(folder) }
        let name = UUID().uuidString + ".rdp"
        let fd = openat(folder, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw Failure.creation }
        let data = request.document
        let success = data.withUnsafeBytes { buffer -> Bool in
            guard let base = buffer.baseAddress else { return false }
            var offset = 0
            while offset < buffer.count {
                let n = write(fd, base.advanced(by: offset), buffer.count - offset)
                if n < 0 && errno == EINTR { continue }
                guard n > 0 else { return false }
                offset += n
            }
            return true
        }
        guard close(fd) == 0, success else {
            unlinkat(folder, name, 0)
            throw Failure.writing
        }
        return directory.appendingPathComponent(name)
    }

    private func remove(_ file: URL, before cutoff: Date?) -> Bool {
        let name = file.lastPathComponent
        guard let id = UUID(uuidString: file.deletingPathExtension().lastPathComponent),
              name == id.uuidString + ".rdp", file == directory.appendingPathComponent(name),
              let folder = try? privateDirectory() else { return false }
        defer { close(folder) }
        var info = stat()
        guard fstatat(folder, name, &info, AT_SYMLINK_NOFOLLOW) == 0 else { return errno == ENOENT }
        guard info.st_mode & S_IFMT == S_IFREG, info.st_uid == geteuid(), info.st_nlink == 1 else { return false }
        if let cutoff, TimeInterval(info.st_mtimespec.tv_sec) >= cutoff.timeIntervalSince1970 { return true }
        return unlinkat(folder, name, 0) == 0
    }

    @discardableResult
    func remove(_ file: URL) -> Bool { remove(file, before: nil) }

    /// On a fresh launch, never follow links or delete unrelated temporary items.
    func sweep(now: Date = .now) {
        guard let folder = try? privateDirectory() else { return }
        defer { close(folder) }
        let copy = dup(folder)
        guard copy >= 0 else { return }
        guard let listing = fdopendir(copy) else { close(copy); return }
        defer { closedir(listing) }
        while let entry = readdir(listing) {
            let count = Int(entry.pointee.d_namlen) + 1
            let name = withUnsafePointer(to: &entry.pointee.d_name) {
                $0.withMemoryRebound(to: CChar.self, capacity: count) {
                    String(validatingCString: $0)
                }
            }
            if let name, name.hasSuffix(".rdp") {
                _ = remove(directory.appendingPathComponent(name), before: now.addingTimeInterval(-Self.lifetime))
            }
        }
    }
}
