#if MYTERM_RDP_P4
import CoreServices
import Darwin
import Foundation

enum RDPFileError: LocalizedError {
    case invalid, changed, storage, space, quarantine, exists, unsupported, timeout
    var errorDescription: String? {
        switch self {
        case .invalid: "僅支援單一一般檔案，大小上限為 100 MiB。請確認檔名及類型。"
        case .changed: "來源檔案或工作階段已變更，傳輸已停止。"
        case .storage: "無法讀寫檔案，請檢查本機位置及權限。"
        case .space: "儲存空間不足。"
        case .quarantine: "無法設定下載安全標記，已取消儲存。"
        case .exists: "同名檔案已存在，請另選名稱。"
        case .unsupported: "無法傳輸此檔案，請確認遠端政策及剪貼簿內容。"
        case .timeout: "檔案傳輸逾時。"
        }
    }
}

enum RDPFileLimits {
    static let size = 100 * 1024 * 1024
    static let chunk = 32 * 1024

    static func valid(_ name: String) -> Bool {
        guard !name.isEmpty, name.utf8.count <= 255, name.utf16.count < 260,
              !name.hasPrefix("."), !name.hasSuffix("."), !name.hasSuffix(" "),
              !name.unicodeScalars.contains(where: {
                  CharacterSet.controlCharacters.contains($0) || CharacterSet.newlines.contains($0)
                      || $0.properties.isBidiControl || "/\\:*?\"<>|".unicodeScalars.contains($0)
              }) else { return false }
        let stem = name.prefix { $0 != "." }.trimmingCharacters(in: .whitespaces).uppercased()
        if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(stem) { return false }
        if stem.count == 4, stem.hasPrefix("COM") || stem.hasPrefix("LPT"),
           let last = stem.last, last.isNumber { return false }
        return true
    }

    static func regular(_ s: stat) -> Bool {
        (s.st_mode & S_IFMT) == S_IFREG && s.st_nlink == 1 && (0...Int64(size)).contains(s.st_size)
    }

    static func resolvedDirectory(_ url: URL) throws -> String {
        // Foundation may shorten /private/tmp to the /tmp symlink. Use the
        // physical path so O_NOFOLLOW_ANY remains in effect at open and recovery.
        guard let path = realpath(url.path, nil) else { throw RDPFileError.storage }
        defer { free(path) }
        return String(cString: path)
    }

    static func local(_ fd: Int32) throws -> statfs {
        var fs = statfs()
        guard fstatfs(fd, &fs) == 0, fs.f_flags & UInt32(MNT_LOCAL) != 0 else { throw RDPFileError.storage }
        return fs
    }
}

/// Keep the actual selected object open. Check both the handle and its
/// directory entry on both sides of every bounded read.
final class RDPFileSource {
    let name: String
    var size: Int { Int(original.st_size) }
    private let path: String
    private let fd: Int32
    private let original: stat
    private(set) var offset = 0

    init(_ url: URL) throws {
        guard url.isFileURL, RDPFileLimits.valid(url.lastPathComponent) else { throw RDPFileError.invalid }
        let path = url.path
        var info = stat()
        guard lstat(path, &info) == 0, RDPFileLimits.regular(info) else { throw RDPFileError.invalid }
        let handle = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard handle >= 0 else { throw RDPFileError.storage }
        do {
            _ = try RDPFileLimits.local(handle)
            var actual = stat()
            guard fstat(handle, &actual) == 0, Self.same(info, actual) else { throw RDPFileError.changed }
        } catch { close(handle); throw error }
        fd = handle
        self.path = path
        name = url.lastPathComponent
        original = info
    }
    deinit { close(fd) }

    private static func same(_ a: stat, _ b: stat) -> Bool {
        RDPFileLimits.regular(b) && a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_size == b.st_size
            && a.st_mtimespec.tv_sec == b.st_mtimespec.tv_sec && a.st_mtimespec.tv_nsec == b.st_mtimespec.tv_nsec
            && a.st_ctimespec.tv_sec == b.st_ctimespec.tv_sec && a.st_ctimespec.tv_nsec == b.st_ctimespec.tv_nsec
    }
    func validate() throws {
        var current = stat()
        guard fstat(fd, &current) == 0, Self.same(original, current),
              lstat(path, &current) == 0, Self.same(original, current) else { throw RDPFileError.changed }
    }

    func read(at position: Int, count: Int) throws -> Data {
        guard position == offset, (1...RDPFileLimits.chunk).contains(count), count <= size - offset
        else { throw RDPFileError.invalid }
        try validate()
        var data = Data(count: count)
        let n = data.withUnsafeMutableBytes { pread(fd, $0.baseAddress, count, off_t(position)) }
        guard n == count else { throw RDPFileError.storage }
        try validate()
        offset += n
        return data
    }
}

/// The encrypted journal tracks partial downloads and temporary Finder copies.
/// A moved, replaced or busy entry is never removed by recovery.
struct RDPFileReceipt: Codable, Equatable {
    let directory: String
    let id: UUID
    let device: dev_t
    let inode: ino_t
    var clipboardName: String? = nil
    var name: String { clipboardName ?? ".myterm-\(id.uuidString).part" }
    var isClipboardDirectory: Bool {
        URL(fileURLWithPath: directory).lastPathComponent == "MyTerm-RDP-\(id.uuidString)"
    }
    private static let marker = "tw.local.MySSHClient.partial"
    private static let service = "MyTerm.RDP.Partials.v1"
    private static let account = "local"
    private static let lock = NSLock()
    #if RDP_DESKTOP_SELFTEST
    private static var memory: Data?
    #endif

    static func tag(_ fd: Int32, id: UUID) throws {
        let bytes = Array(id.uuidString.utf8)
        guard bytes.withUnsafeBytes({ fsetxattr(fd, marker, $0.baseAddress, $0.count, 0, XATTR_CREATE) }) == 0
        else { throw RDPFileError.storage }
    }
    func owns(_ fd: Int32) -> Bool {
        var info = stat()
        var bytes = [UInt8](repeating: 0, count: 36)
        guard fstat(fd, &info) == 0, info.st_dev == device, info.st_ino == inode,
              info.st_uid == geteuid(), RDPFileLimits.regular(info),
              bytes.withUnsafeMutableBytes({ fgetxattr(fd, Self.marker, $0.baseAddress, $0.count, 0, 0) }) == 36
        else { return false }
        return bytes.elementsEqual(id.uuidString.utf8)
    }
    func matches(_ dir: Int32) -> Bool {
        var info = stat()
        return fstatat(dir, name, &info, AT_SYMLINK_NOFOLLOW) == 0 && info.st_dev == device &&
            info.st_ino == inode && RDPFileLimits.regular(info)
    }

    static func update(_ body: (inout [Self]) -> Void) throws {
        lock.lock()
        defer { lock.unlock() }
        #if RDP_DESKTOP_SELFTEST
        let raw = memory
        #else
        let raw = try LocalSecretVaultStore.data(service: service, account: account)
        #endif
        var rows = try raw.map { try JSONDecoder().decode([Self].self, from: $0) } ?? []
        let prior = rows
        body(&rows)
        guard rows != prior else { return }
        let data = try JSONEncoder().encode(rows)
        #if RDP_DESKTOP_SELFTEST
        memory = data
        #else
        try LocalSecretVaultStore.compareAndSave(data, replacing: raw, service: service, account: account)
        #endif
    }
    func forget() { try? Self.update { $0.removeAll { $0 == self } } }

    static func recover() {
        try? update { rows in
            rows.removeAll { entry in
                if let name = entry.clipboardName {
                    guard entry.isClipboardDirectory, RDPFileLimits.valid(name) else { return false }
                }
                let dir = open(entry.directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW_ANY)
                guard dir >= 0 else { return entry.isClipboardDirectory && errno == ENOENT }
                defer { close(dir) }
                guard (try? RDPFileLimits.local(dir)) != nil else { return false }
                let fd = openat(dir, entry.name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)
                guard fd >= 0 else { return errno == ENOENT }
                defer { close(fd) }
                guard flock(fd, LOCK_EX | LOCK_NB) == 0, entry.owns(fd), entry.matches(dir)
                else { return false }
                guard unlinkat(dir, entry.name, 0) == 0 else { return false }
                if entry.isClipboardDirectory { _ = rmdir(entry.directory) }
                return true
            }
        }
    }
    func unmark(_ fd: Int32) { _ = fremovexattr(fd, Self.marker, 0) }
}

/// No destination is opened for writing. Publish only a complete, quarantined
/// regular file by an exclusive rename in the selected directory.
final class RDPFileSink {
    private let dir: Int32
    private let fd: Int32
    private let ticket: RDPFileReceipt
    private let name: String
    private var published = false
    private var publishedTicket: RDPFileReceipt?
    var clipboardURL: URL? {
        guard let receipt = publishedTicket, receipt.owns(fd), receipt.matches(dir) else { return nil }
        return URL(fileURLWithPath: receipt.directory).appendingPathComponent(receipt.name)
    }
    let size: Int
    private(set) var offset = 0

    static func temporaryCopy(name: String, size: Int) throws -> RDPFileSink {
        guard RDPFileLimits.valid(name), (0...RDPFileLimits.size).contains(size) else {
            throw RDPFileError.invalid
        }
        let id = UUID()
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("MyTerm-RDP-" + id.uuidString, isDirectory: true)
        guard mkdir(root.path, 0o700) == 0 else { throw RDPFileError.storage }
        do { return try RDPFileSink(root.appendingPathComponent(name), size: size, id: id) }
        catch { _ = rmdir(root.path); throw error }
    }

    init(_ url: URL, size: Int, id: UUID = UUID()) throws {
        guard url.isFileURL, RDPFileLimits.valid(url.lastPathComponent), (0...RDPFileLimits.size).contains(size)
        else { throw RDPFileError.invalid }
        let root = try RDPFileLimits.resolvedDirectory(url.deletingLastPathComponent())
        let dir = open(root, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW_ANY)
        guard dir >= 0 else { throw RDPFileError.storage }
        var fd: Int32 = -1
        let name = url.lastPathComponent
        let temporary = ".myterm-\(id.uuidString).part"
        do {
            let fs = try RDPFileLimits.local(dir)
            guard fs.f_bsize > 0, UInt64(fs.f_bavail) >= UInt64(size)/UInt64(fs.f_bsize)+1 else {
                throw RDPFileError.space
            }
            var info = stat()
            guard fstatat(dir, name, &info, AT_SYMLINK_NOFOLLOW) != 0, errno == ENOENT
            else { throw RDPFileError.exists }
            fd = openat(dir, temporary, O_CREAT | O_EXCL | O_NOFOLLOW | O_RDWR | O_CLOEXEC, 0o600)
            guard fd >= 0, flock(fd, LOCK_EX | LOCK_NB) == 0, fstat(fd, &info) == 0 else {
                throw RDPFileError.storage
            }
            let item = RDPFileReceipt(directory: root, id: id, device: info.st_dev, inode: info.st_ino)
            try RDPFileReceipt.tag(fd, id: id)
            guard item.owns(fd), item.matches(dir) else { throw RDPFileError.changed }
            try RDPFileReceipt.update { $0.append(item) }
            ticket = item
            self.fd = fd
            self.dir = dir
            self.size = size
            self.name = name
        } catch {
            if fd >= 0 {
                var file = stat(), check = stat()
                if fstat(fd, &file) == 0, fstatat(dir, temporary, &check, AT_SYMLINK_NOFOLLOW) == 0,
                   file.st_dev == check.st_dev, file.st_ino == check.st_ino { unlinkat(dir, temporary, 0) }
                close(fd)
            }
            close(dir)
            throw error
        }
    }

    deinit {
        let owned = published ? publishedTicket : ticket
        if let owned, owned.owns(fd), owned.matches(dir), unlinkat(dir, owned.name, 0) == 0 {
            owned.forget()
        }
        close(fd)
        close(dir)
        if ticket.isClipboardDirectory { _ = rmdir(ticket.directory) }
    }
    func append(_ data: Data, at position: Int) throws {
        guard !published, offset == position, (1...RDPFileLimits.chunk).contains(data.count),
              data.count <= size-offset else { throw RDPFileError.invalid }
        let count = data.withUnsafeBytes { pwrite(fd, $0.baseAddress, $0.count, off_t(position)) }
        guard count == data.count else { throw errno == ENOSPC ? RDPFileError.space : .storage }
        offset += count
    }

    func publish() throws {
        var info = stat(), actual = stat(), path = stat()
        guard !published, offset == size, fstat(fd, &info) == 0, info.st_size == size,
              ticket.owns(fd), ticket.matches(dir), fstat(dir, &actual) == 0,
              lstat(ticket.directory, &path) == 0, actual.st_ino == path.st_ino, actual.st_dev == path.st_dev,
              fchmod(fd, 0o600) == 0, fsync(fd) == 0 else { throw RDPFileError.changed }
        let url = URL(fileURLWithPath: ticket.directory).appendingPathComponent(ticket.name)
        let properties: [String: Any] = [kLSQuarantineTypeKey as String: kLSQuarantineTypeOtherDownload,
                                         kLSQuarantineAgentNameKey as String: "MyTerm",
                                         kLSQuarantineTimeStampKey as String: Date()]
        do { try (url as NSURL).setResourceValue(properties, forKey: .quarantinePropertiesKey) }
        catch { throw RDPFileError.quarantine }
        guard fgetxattr(fd, "com.apple.quarantine", nil, 0, 0, 0) > 0,
              ticket.owns(fd), ticket.matches(dir) else { throw RDPFileError.quarantine }
        // Journal both possible names before the atomic rename. The Finder
        // destination is never registered here and is never a cleanup target.
        if ticket.isClipboardDirectory {
            var receipt = ticket
            receipt.clipboardName = name
            try RDPFileReceipt.update { $0.append(receipt) }
            publishedTicket = receipt
        }
        guard renameatx_np(dir, ticket.name, dir, name, UInt32(RENAME_EXCL)) == 0 else {
            let reason: RDPFileError = errno == EEXIST ? .exists : .storage
            publishedTicket?.forget()
            publishedTicket = nil
            throw reason
        }
        published = true
        if publishedTicket == nil { ticket.unmark(fd) }
        ticket.forget()
    }
}
#endif
