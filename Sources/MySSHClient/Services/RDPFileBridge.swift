#if MYTERM_RDP_P4
import AppKit
import Darwin

/// Private socket only. No local path or file handle ever crosses this boundary.
struct RDPFileMessage {
    enum Op: UInt8 { case select = 1, save, read, write, done, cancel, failed, inspect, visible }
    let op: Op
    let id: UInt32
    let number: Int
    let body: Data

    func encoded() -> Data {
        var result = Data([op.rawValue])
        for v in [id, UInt32(number), UInt32(body.count)] {
            withUnsafeBytes(of: v.bigEndian) { result.append(contentsOf: $0) }
        }
        result.append(body)
        return result
    }

    static func integer(_ data: Data, _ offset: Int) -> UInt32 {
        data.dropFirst(offset).prefix(4).reduce(0) { ($0 << 8) | UInt32($1) }
    }
    static func take(_ data: inout Data) throws -> Self? {
        guard data.count >= 13 else { return nil }
        let size = Int(integer(data, 9))
        guard size <= RDPFileLimits.chunk, let op = Op(rawValue: data[data.startIndex]),
              integer(data, 1) != 0 else { throw RDPFileError.invalid }
        guard data.count >= 13 + size else { return nil }
        let message = Self(op: op, id: integer(data, 1), number: Int(integer(data, 5)),
                           body: Data(data.dropFirst(13).prefix(size)))
        data.removeFirst(13 + size)
        return message
    }
}

@MainActor
final class RDPFileBridge: NSObject {
    private enum Phase { case idle, describing, sending, receiving }
    private let socket: Int32
    private let child: pid_t
    private let current: () -> Bool
    private let source: DispatchSourceRead
    private var phase = Phase.idle
    private var buffer = Data()
    private var job: UInt32 = 0
    private var last: UInt32 = 0
    private var deadline = DispatchTime.now()
    private var outgoing: RDPFileSource?
    private var incoming: RDPFileSink?
    private let board: NSPasteboard
    private var stamp = 0
    // Only an already active job can continue without foreground focus.
    // The signed desktop reports its own in-window HUD visibility.
    private var visibleUntil: DispatchTime = .now()
    private var copy: RDPFileSink?
    private var copyVersion = 0
    private var expiry: Timer?
    private static let owner = NSPasteboard.PasteboardType("tw.local.MySSHClient.rdp-file")
    private var observers = [(NotificationCenter, NSObjectProtocol)]()
    private var clock: Timer?
    private var stopped = false

    init(socket: Int32, child: pid_t, board: NSPasteboard = .general, current: @escaping () -> Bool) {
        self.board = board
        self.socket = socket
        self.child = child
        self.current = current
        source = DispatchSource.makeReadSource(fileDescriptor: socket, queue: .main)
        super.init()
        source.setEventHandler { [weak self] in self?.receive() }
        source.setCancelHandler { close(socket) }
        source.resume()
        func watch(_ center: NotificationCenter, _ name: Notification.Name) {
            let observation = center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.cancel(); self?.releaseCopy() }
            }
            observers.append((center, observation))
        }
        let workspace = NSWorkspace.shared.notificationCenter
        watch(workspace, NSWorkspace.willSleepNotification)
        watch(workspace, NSWorkspace.screensDidSleepNotification)
        watch(workspace, NSWorkspace.sessionDidResignActiveNotification)
        watch(DistributedNotificationCenter.default(), .init("com.apple.screenIsLocked"))
    }

    func stop() {
        guard !stopped else { return }
        stopped = true
        releaseCopy()
        reset()
        observers.forEach { $0.0.removeObserver($0.1) }
        observers = []
        source.cancel()
    }

    private var foreground: Bool {
        NSWorkspace.shared.frontmostApplication?.processIdentifier == child
    }

    private func allowed() -> Bool {
        guard !stopped, current(), board.changeCount == stamp else { return false }
        switch phase {
        case .idle, .describing: return foreground
        case .sending, .receiving:
            return foreground || DispatchTime.now() < visibleUntil
        }
    }

    private func reset() {
        job = 0
        phase = .idle
        clock?.invalidate()
        clock = nil
        visibleUntil = .now()
        outgoing = nil
        incoming = nil
    }

    private func send(_ op: RDPFileMessage.Op, _ number: Int = 0, _ body: Data = Data()) {
        guard !stopped, job != 0 else { return }
        let packet = RDPFileMessage(op: op, id: job, number: number, body: body).encoded()
        let sent = packet.withUnsafeBytes { Darwin.send(socket, $0.baseAddress, $0.count, MSG_DONTWAIT) }
        if sent != packet.count { stop() }
    }

    private func cancel() {
        guard job != 0 else { return }
        send(.cancel)
        reset()
    }

    private func failed(_ error: Error) {
        // Only fixed, localized reasons cross the socket. Never send a
        // raw file-system error, which could disclose the selected URL.
        let reason = (error as? RDPFileError ?? .storage).localizedDescription
        send(.failed, 0, Data(reason.utf8))
        reset()
    }

    private func arm() {
        deadline = .now() + .seconds(60)
        if clock != nil { return }
        let check = Timer(timeInterval: 0.5, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self, self.job != 0 else { return }
                if !self.allowed() { self.cancel() }
                else if self.deadline < .now() { self.failed(RDPFileError.timeout) }
            }
        }
        RunLoop.main.add(check, forMode: .common)
        clock = check
    }

    private func receive() {
        var chunk = Data(count: RDPFileLimits.chunk + 13)
        let n = chunk.withUnsafeMutableBytes { recv(socket, $0.baseAddress, $0.count, MSG_DONTWAIT) }
        if n < 0 && (errno == EINTR || errno == EAGAIN) { return }
        guard n > 0 else { stop(); return }
        buffer.append(chunk.prefix(n))
        do {
            while !stopped, let packet = try RDPFileMessage.take(&buffer) {
                do { try handle(packet) } catch { failed(error) }
            }
        } catch { stop() }
    }

    private func handle(_ message: RDPFileMessage) throws {
        let value = message.number
        let bytes = message.body
        if message.op == .select || message.op == .inspect {
            guard phase == .idle, message.id > last, bytes.isEmpty else { stop(); return }
            reset()
            last = message.id
            job = message.id
            stamp = board.changeCount
            guard allowed(), UInt32(truncatingIfNeeded: stamp) == UInt32(value)
            else { failed(RDPFileError.changed); return }
            arm()
            if message.op == .select { try pasteFinderFile() }
            else { phase = .describing; send(.inspect) }
            return
        }
        // A response to a retired transfer cannot be consumed by the next one.
        guard job == message.id else { return }
        if message.op == .cancel { reset(); return }
        if message.op == .visible {
            guard bytes.isEmpty, value <= 1, phase == .sending || phase == .receiving,
                  current(), board.changeCount == stamp, DispatchTime.now() < deadline,
                  foreground || DispatchTime.now() < visibleUntil else { cancel(); return }
            // Never refresh the transfer deadline or restart a retired job.
            visibleUntil = value == 1 ? .now() + .milliseconds(350) : .now()
            if !allowed() { cancel() }
            return
        }
        guard allowed() else { cancel(); return }
        guard DispatchTime.now() < deadline else { throw RDPFileError.timeout }
        arm()
        switch message.op {
        case .save:
            guard phase == .describing, value <= RDPFileLimits.size, bytes.count <= 255,
                  let name = String(data: bytes, encoding: .utf8), RDPFileLimits.valid(name)
            else { throw RDPFileError.invalid }
            // A fresh remote offer following the user's foreground copy.
            let sink = try RDPFileSink.temporaryCopy(name: name, size: value)
            guard allowed(), foreground else { throw RDPFileError.changed }
            incoming = sink
            phase = .receiving
            send(.save, value)
        case .read:
            guard phase == .sending, bytes.count == 4, let outgoing else { throw RDPFileError.invalid }
            let data = try outgoing.read(at: value, count: Int(RDPFileMessage.integer(bytes, 0)))
            guard allowed() else { cancel(); return }
            send(.read, value, data)
        case .write:
            guard phase == .receiving, let incoming else { throw RDPFileError.invalid }
            try incoming.append(bytes, at: value)
            send(.write, incoming.offset)
        case .done:
            guard bytes.isEmpty else { throw RDPFileError.invalid }
            if let incoming, phase == .receiving, incoming.size == value {
                try incoming.publish()
                try putOnClipboard(incoming)
            } else if let outgoing, phase == .sending, value == outgoing.size, outgoing.offset == value {
                try outgoing.validate()
            } else { throw RDPFileError.invalid }
            // The last byte alone is not proof of a pasteable Finder item.
            send(.done, value)
            reset()
        default: throw RDPFileError.unsupported
        }
    }

    /// The helper only sees a pasteboard version. Resolve the file URL here
    /// after the authenticated foreground desktop has requested an explicit paste.
    static func finderURL(_ board: NSPasteboard, version: Int) throws -> URL {
        guard board.changeCount == version, let items = board.pasteboardItems,
              items.count == 1, let item = items.first, !item.types.contains(owner),
              let value = item.string(forType: .fileURL), value.utf8.count <= 8192,
              let url = URL(string: value), url.isFileURL, url.path.hasPrefix("/"),
              url.user == nil, url.password == nil, url.port == nil, url.query == nil, url.fragment == nil,
              [nil, "", "localhost"].contains(url.host), !url.path.utf8.contains(0),
              board.changeCount == version else { throw RDPFileError.invalid }
        return url
    }

    private func pasteFinderFile() throws {
        let file = try RDPFileSource(Self.finderURL(board, version: stamp))
        try file.validate()
        guard allowed(), foreground else { throw RDPFileError.changed }
        outgoing = file
        phase = .sending
        send(.select, file.size, Data(file.name.utf8))
    }

    private func putOnClipboard(_ completed: RDPFileSink) throws {
        guard let url = completed.clipboardURL, allowed() else { throw RDPFileError.changed }
        let item = NSPasteboardItem()
        guard item.setString(url.absoluteString, forType: .fileURL),
              item.setString(UUID().uuidString, forType: Self.owner) else { throw RDPFileError.storage }
        guard board.changeCount == stamp else { throw RDPFileError.changed }
        board.prepareForNewContents(with: .currentHostOnly)
        guard board.writeObjects([item]) else { throw RDPFileError.storage }
        releaseCopy()
        copyVersion = board.changeCount
        copy = completed
        let until = DispatchTime.now() + .seconds(300)
        let timer = Timer(timeInterval: 0.5, repeats: true) { [weak self] timer in
            MainActor.assumeIsolated {
                guard let self else { timer.invalidate(); return }
                if !self.current() || self.board.changeCount != self.copyVersion || .now() >= until {
                    self.releaseCopy()
                }
            }
        }
        RunLoop.main.add(timer, forMode: .common)
        expiry = timer
    }

    private func releaseCopy() {
        expiry?.invalidate()
        expiry = nil
        if copy != nil, board.changeCount == copyVersion {
            board.clearContents()
        }
        copy = nil
    }
}
#endif
