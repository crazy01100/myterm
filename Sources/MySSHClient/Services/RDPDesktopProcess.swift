#if MYTERM_RDP_P4
import AppKit
import CryptoKit
import Darwin
import MachO
import os
import Security

enum RDPDesktopFailure: LocalizedError {
    case unavailable, target, unsupportedAddress, unreachable, interrupted, invalid, denied, certificate, cleanup
    var errorDescription: String? {
        switch self {
        case .unavailable: "無法驗證 MyTerm 遠端桌面元件。可從主機選單改用 Windows App。"
        case .target: "目前的 RDP 目標已失效，請重新確認。"
        case .unsupportedAddress: "不支援的連線位址。"
        case .unreachable: "無法連線，請確認主機、連接埠或 VPN。"
        case .interrupted: "遠端桌面連線已中斷。"
        case .invalid: "無法確認遠端桌面狀態，已停止連線。"
        case .denied: "遠端桌面拒絕登入。"
        case .certificate: "未能驗證遠端桌面憑證。請至 Known Hosts 的 RDP 頁面核對指紋及封鎖狀態。"
        case .cleanup: "遠端桌面已結束，本次暫存尚未清除。"
        }
    }
}

/// The exact manifest digest lives in the signed executable, outside editable preferences.
/// Neither the executable path nor the sandbox profile comes from a synced card or a preference.
struct RDPDesktopEngine {
    private struct Seal: Decodable {
        let build, cdhash, sha256, profile: String
        let dependencies: [String: String]
    }
    private static var manifest: String? {
        guard let image = _dyld_get_image_header(0) else { return nil }
        let header = UnsafeRawPointer(image).assumingMemoryBound(to: mach_header_64.self)
        var size: UInt = 0
        guard let bytes = getsectiondata(header, "__TEXT", "__rdp_seal", &size), size == 64 else { return nil }
        return String(bytes: UnsafeBufferPointer(start: bytes, count: 64), encoding: .ascii)
    }
    let sessionRoot: URL
    let frameworks: URL
    let app: URL
    let binary: URL
    let profile: URL
    private let seal: Seal
    private static func digest(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    static var supported: Bool {
        guard #available(macOS 27, *) else { return false }
        guard Bundle.main.object(forInfoDictionaryKey: "MyTermNativeRDP") as? Bool == true,
              manifest != nil else { return false }
        let development = Bundle.main.object(forInfoDictionaryKey: "MyTermDevelopmentMode") as? Bool == true
        return Bundle.main.bundleIdentifier == (development ? "tw.local.MySSHClient.Development" : "tw.local.MySSHClient")
    }

    init() throws {
        #if RDP_DESKTOP_SELFTEST
        guard let testBundle = ProcessInfo.processInfo.environment["P6_TEST_BUNDLE"],
              let scratch = ProcessInfo.processInfo.environment["P6_TEST_SCRATCH"] else {
            throw RDPDesktopFailure.unavailable
        }
        let dev = URL(fileURLWithPath: testBundle, isDirectory: true)
        sessionRoot = URL(fileURLWithPath: scratch, isDirectory: true)
        #else
        guard Self.supported else { throw RDPDesktopFailure.unavailable }
        let dev = Bundle.main.bundleURL
        sessionRoot = AppPaths.rootDirectory.appendingPathComponent("RDP Sessions", isDirectory: true)
        #endif
        let contents = dev.appendingPathComponent("Contents", isDirectory: true)
        app = contents.appendingPathComponent("Helpers/MyTerm Desktop.app", isDirectory: true)
        frameworks = app.appendingPathComponent("Contents/Frameworks", isDirectory: true)
        binary = app.appendingPathComponent("Contents/MacOS/Desktop")
        profile = app.appendingPathComponent("Contents/Resources/guest.sb")
        let file = contents.appendingPathComponent("Resources/Desktop.json")
        guard file.resolvingSymlinksInPath().path == file.path,
              let data = try? Data(contentsOf: file), Self.digest(data) == Self.manifest,
              let value = try? JSONDecoder().decode(Seal.self, from: data),
              value.dependencies.count == 5,
              value.dependencies.keys.allSatisfy({ !$0.contains("/") && $0.hasSuffix(".dylib") })
        else { throw RDPDesktopFailure.unavailable }
        seal = value
    }

    private func requirement() throws -> SecRequirement {
        var rule: SecRequirement?
        let text = "cdhash H\"\(seal.cdhash)\""
        guard SecRequirementCreateWithString(text as CFString, [], &rule) == errSecSuccess, let rule
        else { throw RDPDesktopFailure.unavailable }
        return rule
    }

    func validate() throws {
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: frameworks.path),
              Set(names) == Set(seal.dependencies.keys) else { throw RDPDesktopFailure.unavailable }
        let files = seal.dependencies.map { (frameworks.appendingPathComponent($0.key), $0.value) }
        for (file, hash) in files + [(binary, seal.sha256), (profile, seal.profile)] {
            let real = file.resolvingSymlinksInPath()
            guard real.path == file.path, real.path.hasPrefix(app.path + "/"),
                  let bytes = try? Data(contentsOf: real, options: .mappedIfSafe), Self.digest(bytes) == hash
            else { throw RDPDesktopFailure.unavailable }
        }
        var code: SecStaticCode?
        guard binary.path == binary.resolvingSymlinksInPath().path,
              SecStaticCodeCreateWithPath(app as CFURL, [], &code) == errSecSuccess, let code,
              SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSStrictValidate), try requirement()) == errSecSuccess,
              let bundle = Bundle(url: app), bundle.bundleIdentifier == "tw.local.MySSHClient.Desktop",
              bundle.object(forInfoDictionaryKey: "CFBundleVersion") as? String == seal.build,
              bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String == "3.35.1",
              bundle.executableURL?.path == binary.path else { throw RDPDesktopFailure.unavailable }
    }

    func validProcess(_ pid: pid_t) -> Bool {
        var code: SecCode?
        let attributes = [kSecGuestAttributePid as String: NSNumber(value: pid)] as CFDictionary
        guard pid > 1, let rule = try? requirement(),
              SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess, let code,
              SecCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSStrictValidate), rule) == errSecSuccess
        else { return false }
        return true
    }
}

// Only a direction byte and its decision cross this per-child socket.
// Neither clipboard data nor login data belongs on this control channel.
enum RDPTextOperation: UInt8 {
    case pasteToWindows = 1
    case copyToMac = 2
}

final class RDPDesktopProcess: Sendable {
    // A single worker owns the live socket and child. An unreaped child cannot be
    // assigned to another process. Stop and nonblocking reap share this lock.
    private struct State {
        var title: String?
        var login: RDPDesktopLogin?
        var check: RDPPeerCheck?
        var dynamicResolution = false
        var displayAnchor: String?
        var allowSharing: (@MainActor @Sendable () -> Bool)?
        var child: pid_t = 0
        var stopped = false
        var folder: URL?
    }
    private let lock = OSAllocatedUnfairLock(initialState: State())
    private var isStopped: Bool { lock.withLock { $0.stopped } }

    @MainActor func configure(title: String, login: RDPDesktopLogin, check: RDPPeerCheck,
                              dynamicResolution: Bool = false,
                              screen: NSScreen? = nil,
                              allowSharing: (@MainActor @Sendable () -> Bool)? = nil) {
        // SDL and Core Graphics use top-left global points. The native display ID
        // is not an SDL display ID. Only the local child receives this anchor.
        let anchor = (screen?.deviceDescription[NSDeviceDescriptionKey("NSScreenNumber")] as? NSNumber)
            .flatMap { number -> String? in
                let bounds = CGDisplayBounds(number.uint32Value)
                guard !bounds.isEmpty, let x = Int32(exactly: bounds.midX.rounded(.down)),
                      let y = Int32(exactly: bounds.midY.rounded(.down)) else { return nil }
                return "\(x),\(y)"
            }
        lock.withLock { state in
            state.title = title
            state.login = login
            state.check = check
            state.dynamicResolution = dynamicResolution
            state.displayAnchor = anchor
            state.allowSharing = allowSharing
        }
    }

    private func authorizeText(_ fd: Int32, child: pid_t) -> DispatchSourceRead {
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: .main)
        source.setCancelHandler { close(fd) }
        source.setEventHandler { [weak self] in
            var request: UInt8 = 0
            guard let self, recv(fd, &request, 1, MSG_DONTWAIT) == 1 else {
                source.cancel()
                return
            }
            let check = self.lock.withLock { state in
                !state.stopped && state.child == child ? state.allowSharing : nil
            }
            var response: UInt8 = 0
            if RDPTextOperation(rawValue: request) != nil,
               NSWorkspace.shared.frontmostApplication?.processIdentifier == child,
               MainActor.assumeIsolated({ check?() == true }) {
                response = request
            }
            if send(fd, &response, 1, MSG_DONTWAIT) != 1 { source.cancel() }
        }
        source.resume()
        return source
    }

    func stop() {
        if let check = lock.withLock({ $0.check }) {
            DispatchQueue.main.async { check.cancel() }
        }
        if let login = lock.withLock({ $0.login }) {
            DispatchQueue.main.async { login.cancel() }
        }
        // Never address another instance by app name. This is the unreaped child
        // owned by this connection, including a pending authentication dialog.
        let folder = lock.withLock { state -> URL? in
            state.stopped = true
            if state.child > 1 { _ = kill(state.child, SIGKILL) }
            return state.folder
        }
        // An app quit can end the worker queue before its normal cleanup runs.
        // The worker rechecks this exact private directory after reaping.
        if let folder { try? FileManager.default.removeItem(at: folder) }
    }

    @MainActor
    func bringForward() {
        let pid = lock.withLock { $0.stopped ? 0 : $0.child }
        guard pid > 1, let engine = try? RDPDesktopEngine(), engine.validProcess(pid),
              let app = NSRunningApplication(processIdentifier: pid),
              app.executableURL?.path == engine.binary.path else { return }
        app.unhide()
        app.activate(options: [.activateAllWindows])
    }

    private func reap() {
        for count in 0...100 {
            let done = lock.withLock { state -> Bool in
                let child = state.child
                guard child > 1 else { return true }
                if count == 100 { _ = kill(child, SIGKILL) }
                var status: Int32 = 0
                var value: pid_t
                repeat { value = waitpid(child, &status, count == 100 ? 0 : WNOHANG) }
                while value == -1 && errno == EINTR
                if value == 0 { return false }
                state.child = 0
                return true
            }
            if done { return }
            usleep(20_000)
        }
    }

    static func allowedDestination(_ address: UnsafePointer<sockaddr>) -> Bool {
        switch Int32(address.pointee.sa_family) {
        case AF_INET:
            let ip = address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                UInt32(bigEndian: $0.pointee.sin_addr.s_addr)
            }
            return ip >> 24 != 0 && ip >> 24 != 127 && ip >> 24 < 224 && ip >> 16 != 0xa9fe
        case AF_INET6:
            var ip = address.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee.sin6_addr }
            return withUnsafeBytes(of: &ip) { bytes in
                // Exclude unspecified, loopback, IPv4-compatible/mapped, link-local and multicast.
                bytes.prefix(12).contains(where: { $0 != 0 }) &&
                    !(bytes.prefix(10).allSatisfy { $0 == 0 } && bytes[10] == 255 && bytes[11] == 255) &&
                    !(bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80) && bytes[0] != 0xff
            }
        default: return false
        }
    }

    // Resolve once, then try exactly one TCP peer. FreeRDP inherits this socket;
    // the worker's profile prohibits a new network connection.
    private func connectOnce(_ target: RDPConnectionRequest) throws -> Int32 {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        hints.ai_protocol = IPPROTO_TCP
        hints.ai_flags = AI_NUMERICSERV
        var addresses: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(target.host, String(target.port), &hints, &addresses) == 0, let addresses
        else { throw RDPDesktopFailure.unreachable }
        defer { freeaddrinfo(addresses) }
        let peer = addresses.pointee
        guard [AF_INET, AF_INET6].contains(peer.ai_family), !isStopped else { throw RDPDesktopFailure.target }
        #if !RDP_DESKTOP_SELFTEST
        guard Self.allowedDestination(peer.ai_addr) else { throw RDPDesktopFailure.unsupportedAddress }
        #endif
        let fd = socket(peer.ai_family, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else { throw RDPDesktopFailure.unreachable }
        var keep = false
        defer { if !keep { close(fd) } }
        var one: Int32 = 1
        guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0, fcntl(fd, F_SETFL, O_NONBLOCK) == 0,
              setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, socklen_t(MemoryLayout.size(ofValue: one))) == 0,
              Darwin.connect(fd, peer.ai_addr, peer.ai_addrlen) == 0 || errno == EINPROGRESS
        else { throw RDPDesktopFailure.unreachable }
        var item = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        var error: Int32 = 0
        var size = socklen_t(MemoryLayout.size(ofValue: error))
        for _ in 0..<85 {
            if isStopped { throw CancellationError() }
            let count = poll(&item, 1, 100)
            if count == 0 || (count < 0 && errno == EINTR) { continue }
            guard count == 1, item.revents == Int16(POLLOUT),
                  getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) == 0, error == 0,
                  fcntl(fd, F_SETFL, 0) == 0 else { throw RDPDesktopFailure.unreachable }
            keep = true
            return fd
        }
        throw RDPDesktopFailure.unreachable
    }

    private func spawn(_ engine: RDPDesktopEngine, folder: URL, gpu: Bool,
                       stream: Int32, events: Int32, input: Int32, credentials: Int32, policy: Int32,
                       files: Int32) throws -> pid_t {
        let args = ["/usr/bin/sandbox-exec", "-D", "LOCAL=" + folder.path, "-D", "GUI=" + engine.app.path,
                    "-D", "LIBS=" + engine.frameworks.path, "-D", "PFX=" + engine.frameworks.path,
                    "-f", engine.profile.path, engine.binary.path, "/args-from:fd:9"]
        var env = ["PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C", "SDL_AUDIODRIVER=dummy",
                   "SDL_VIDEO_DRIVER=cocoa", "P2_SOCKET=8", "KRB5CCNAME=FILE:/var/empty/no-cache", "WLOG_LEVEL=OFF"]
        for name in ["HOME", "TMPDIR", "CFFIXED_USER_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME"] {
            env.append(name + "=" + folder.path)
        }
        env.append("MYTERM_FILE_CHANNEL=12")
        if let anchor = lock.withLock({ $0.displayAnchor }) {
            env.append("MYTERM_DISPLAY_ANCHOR=\(anchor)")
        }
        if !gpu { env += ["LAB_DRAW=cpu", "SDL_RENDER_DRIVER=software"] }
        #if RDP_DESKTOP_SELFTEST
        env.append("SSL_CERT_FILE=" + folder.appendingPathComponent("root.pem").path)
        #endif
        var actions: posix_spawn_file_actions_t?
        var attr: posix_spawnattr_t?
        guard posix_spawn_file_actions_init(&actions) == 0 else { throw RDPDesktopFailure.unavailable }
        defer { posix_spawn_file_actions_destroy(&actions) }
        guard posix_spawnattr_init(&attr) == 0 else { throw RDPDesktopFailure.unavailable }
        defer { posix_spawnattr_destroy(&attr) }
        // Avoid collisions with the child's fixed descriptors, including when app files occupy 7 or 8.
        let tcp = fcntl(stream, F_DUPFD_CLOEXEC, 13)
        let channel = fcntl(events, F_DUPFD_CLOEXEC, 13)
        let config = fcntl(input, F_DUPFD_CLOEXEC, 13)
        let login = fcntl(credentials, F_DUPFD_CLOEXEC, 13)
        let consent = fcntl(policy, F_DUPFD_CLOEXEC, 13)
        let transfer = fcntl(files, F_DUPFD_CLOEXEC, 13)
        defer { for fd in [tcp, channel, config, login, consent, transfer] where fd >= 0 { close(fd) } }
        guard tcp >= 0, channel >= 0, config >= 0, login >= 0, consent >= 0,
              posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT)) == 0,
              posix_spawn_file_actions_addchdir(&actions, folder.path) == 0,
              posix_spawn_file_actions_adddup2(&actions, config, 9) == 0,
              posix_spawn_file_actions_adddup2(&actions, login, 10) == 0,
              posix_spawn_file_actions_adddup2(&actions, consent, 11) == 0,
              posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0) == 0,
              posix_spawn_file_actions_adddup2(&actions, STDOUT_FILENO, STDERR_FILENO) == 0,
              posix_spawn_file_actions_adddup2(&actions, tcp, 7) == 0,
              posix_spawn_file_actions_adddup2(&actions, channel, 8) == 0 else { throw RDPDesktopFailure.unavailable }
        guard transfer >= 13, posix_spawn_file_actions_adddup2(&actions, transfer, 12) == 0 else {
            throw RDPDesktopFailure.unavailable
        }
        guard posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) == 0 else {
            throw RDPDesktopFailure.unavailable
        }
        let av = args.map { strdup($0) } + [nil]
        let ev = env.map { strdup($0) } + [nil]
        defer { av.forEach { free($0) }; ev.forEach { free($0) } }
        guard !isStopped else { throw CancellationError() }
        var spawned: pid_t = 0
        guard posix_spawn(&spawned, args[0], &actions, &attr, av, ev) == 0, spawned > 1 else {
            throw RDPDesktopFailure.unavailable
        }
        // The child is waiting for configuration. If cancellation raced spawn,
        // stop this exact child now, then let the owner reap it before returning.
        let pid = spawned
        lock.withLock { state in
            state.child = pid
            if state.stopped { _ = kill(pid, SIGKILL) }
        }
        return pid
    }

    private func pair() throws -> (Int32, Int32) {
        var fds = [Int32](repeating: -1, count: 2)
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else { throw RDPDesktopFailure.unavailable }
        var value: Int32 = 1
        for fd in fds {
            guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0,
                  setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &value, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
                fds.forEach { close($0) }
                throw RDPDesktopFailure.unavailable
            }
        }
        return (fds[0], fds[1])
    }

    // Sent only to the verified local helper. The account is an editable UI hint,
    // never a FreeRDP startup username, process argument or credential.
    static func loginPreamble(token: UUID, account: String) throws -> [UInt8] {
        let bytes = account.utf8
        guard bytes.count <= 256, !bytes.contains(where: { $0 < 32 || $0 == 127 }) else {
            throw RDPDesktopFailure.invalid
        }
        var id = token.uuid
        var data = withUnsafeBytes(of: &id) { Array($0) }
        data.append(UInt8(bytes.count >> 8))
        data.append(UInt8(truncatingIfNeeded: bytes.count))
        data.append(contentsOf: bytes)
        return data
    }

    private func sendBytes(_ bytes: [UInt8], to fd: Int32) throws {
        let n = bytes.withUnsafeBytes { send(fd, $0.baseAddress, $0.count, 0) }
        guard n == bytes.count else { throw RDPDesktopFailure.interrupted }
    }

    private func proof(_ socket: Int32) throws -> RDPProof {
        var bytes = [UInt8](repeating: 0, count: 82)
        var timeout = timeval(tv_sec: 3, tv_usec: 0)
        guard setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                         socklen_t(MemoryLayout<timeval>.size)) == 0,
              bytes.withUnsafeMutableBytes({ recv(socket, $0.baseAddress, $0.count, MSG_WAITALL) }) == bytes.count
        else { throw RDPDesktopFailure.certificate }
        return try RDPProof(bytes: bytes)
    }

    private func authenticate(_ request: RDPConnectionRequest, socket: Int32, valid: () -> Bool) throws {
        let peer = try proof(socket)
        guard valid(), let check = lock.withLock({ $0.check }) else { throw RDPDesktopFailure.target }
        var packet = Data([0])
        defer { packet.resetBytes(in: packet.indices) }
        if var answer = try credentials(peer: peer, socket: socket, valid: valid) {
            defer { answer.erase() }
            packet = try answer.packet(for: request)
        }
        // No fallback, partial-write retry or second credential request.
        guard valid() else { throw RDPDesktopFailure.target }
        // Make the last version check and nonblocking send indivisible with
        // respect to main-thread revocation, account changes and card edits.
        try DispatchQueue.main.sync {
            guard !isStopped, packet.count == 1 || check.permitsDelivery() else {
                throw RDPDesktopFailure.certificate
            }
            let sent = packet.withUnsafeBytes { send(socket, $0.baseAddress, $0.count, MSG_DONTWAIT) }
            guard sent == packet.count else { throw RDPDesktopFailure.interrupted }
        }
    }

    private func credentials(peer: RDPProof, socket: Int32, valid: () -> Bool) throws -> RDPDesktopCredentials? {
        guard let panel = lock.withLock({ $0.login }), let check = lock.withLock({ $0.check })
        else { throw RDPDesktopFailure.invalid }
        let ready = DispatchSemaphore(value: 0)
        let response = OSAllocatedUnfairLock<Result<RDPDesktopCredentials?, Error>?>(initialState: nil)
        DispatchQueue.main.async {
            let finish: RDPDesktopLogin.Reply = { result in
                response.withLock { $0 = result }
                ready.signal()
            }
            check.authorize(peer) { result in
                switch result {
                case .failure(let error): finish(.failure(error))
                case .success(false): finish(.success(nil))
                case .success(true):
                    guard check.permitsDelivery() else { finish(.failure(RDPDesktopFailure.certificate)); return }
                    panel.begin(peer: peer.peer.hash, completion: finish)
                }
            }
        }
        defer {
            lock.withLock { $0.login = nil }
            DispatchQueue.main.async { panel.cancel() }
        }
        let deadline = DispatchTime.now() + .seconds(115)
        while ready.wait(timeout: .now() + .milliseconds(200)) == .timedOut {
            var check = pollfd(fd: socket, events: Int16(POLLIN), revents: 0)
            guard !isStopped, DispatchTime.now() < deadline, poll(&check, 1, 0) == 0
            else { throw RDPDesktopFailure.interrupted }
        }
        guard valid(), let result = response.withLock({ state in
            defer { state = nil }
            return state
        }) else { throw RDPDesktopFailure.target }
        return try result.get()
    }

    func run(_ request: RDPConnectionRequest, gpu: Bool, token: UUID,
             current: () -> Bool, receive: (RDPDesktopSignal) -> Bool) throws {
        let engine = try RDPDesktopEngine()
        try engine.validate()
        let root = engine.sessionRoot
        let folder = root.appendingPathComponent(token.uuidString, isDirectory: true)
        guard root.resolvingSymlinksInPath().path == root.path,
              !isStopped && current() else { throw RDPDesktopFailure.target }
        if mkdir(root.path, 0o700) != 0 && errno != EEXIST { throw RDPDesktopFailure.unavailable }
        var attributes = stat()
        guard lstat(root.path, &attributes) == 0, attributes.st_uid == geteuid(),
              attributes.st_mode & 0o077 == 0, attributes.st_mode & S_IFMT == S_IFDIR else {
            throw RDPDesktopFailure.unavailable
        }
        try lock.withLock { state in
            guard !state.stopped, state.folder == nil, mkdir(folder.path, 0o700) == 0 else {
                throw RDPDesktopFailure.unavailable
            }
            state.folder = folder
        }
        var failure: Error?
        do {
            try session(engine, folder: folder, request: request, gpu: gpu, token: token,
                        current: current, receive: receive)
        } catch { failure = error }
        lock.withLock { $0.folder = nil }
        do { try FileManager.default.removeItem(at: folder) }
        catch CocoaError.fileNoSuchFile where isStopped { }
        catch { throw RDPDesktopFailure.cleanup }
        if let failure { throw failure }
    }

    private func session(_ engine: RDPDesktopEngine, folder: URL, request: RDPConnectionRequest,
                         gpu: Bool, token: UUID, current: () -> Bool,
                         receive: (RDPDesktopSignal) -> Bool) throws {
        #if RDP_DESKTOP_SELFTEST
        guard request.host == "127.0.0.1", request.port >= 1024 else { throw RDPDesktopFailure.invalid }
        try DesktopFixture.prepare(folder, request)
        #endif
        let stream = try connectOnce(request)
        defer { close(stream) }
        guard !isStopped && current() else { throw RDPDesktopFailure.target }
        let (events, remote) = try pair()
        var clientEvents: Int32? = remote
        defer { close(events); if let clientEvents { close(clientEvents) } }
        let (writer, reader) = try pair()
        defer { close(writer); close(reader) }
        let (credentials, childCredentials) = try pair()
        var pendingChild: Int32? = childCredentials
        defer {
            if let check = lock.withLock({ $0.check }) { DispatchQueue.main.async { check.cancel() } }
        }
        defer { close(credentials); if let pendingChild { close(pendingChild) } }
        // All native sessions negotiate capability. No file is offered
        // before a foreground copy or paste and a per-file confirmation.
        let (fileParent, fileChild) = try pair()
        var ownsChild = true
        var bridge: RDPFileBridge?
        defer {
            if ownsChild { close(fileChild) }
            if let bridge { DispatchQueue.main.async { bridge.stop() } }
            else { close(fileParent) }
        }
        for socket in [fileParent, fileChild] {
            var capacity: Int32 = 128 * 1024
            guard setsockopt(socket, SOL_SOCKET, SO_SNDBUF, &capacity,
                             socklen_t(MemoryLayout<Int32>.size)) == 0 else { throw RDPDesktopFailure.unavailable }
        }
        let (parentPolicy, childPolicy) = try pair()
        let pid: pid_t
        do {
            pid = try spawn(engine, folder: folder, gpu: gpu, stream: stream, events: remote,
                            input: reader, credentials: childCredentials, policy: childPolicy, files: fileChild)
        } catch {
            close(parentPolicy)
            close(childPolicy)
            throw error
        }
        close(childPolicy)
        close(fileChild)
        ownsChild = false
        let policy = authorizeText(parentPolicy, child: pid)
        defer { policy.cancel() }
        close(childCredentials)
        pendingChild = nil
        close(remote)
        clientEvents = nil
        defer {
            shutdown(events, SHUT_RDWR)
            shutdown(stream, SHUT_RDWR)
            shutdown(writer, SHUT_RDWR)
            reap()
        }
        var valid = false
        for _ in 0..<160 {
            guard !isStopped else { throw CancellationError() }
            if engine.validProcess(pid) { valid = true; break }
            usleep(25_000)
        }
        guard valid else { throw RDPDesktopFailure.unavailable }
        guard current() && !isStopped else { throw RDPDesktopFailure.target }
        let title = lock.withLock { $0.title } ?? RDPDesktopTitle.make(request, name: "")
        bridge = DispatchQueue.main.sync {
            RDPFileBridge(socket: fileParent, child: pid) { [weak self] in
                guard let self, let allowed = self.lock.withLock({ state in
                    !state.stopped && state.child == pid ? state.allowSharing : nil
                }) else { return false }
                return allowed()
            }
        }
        let baseOptions = ["/v:|:\(request.port)", "/server-name:\(request.host)", "/size:1920x1080",
                       "/t:" + title, "/client-hostname:MYTERM", "/sec:ext", "+clipboard",
                       "-grab-keyboard", "-grab-mouse", "-auto-reconnect", "/audio-mode:none",
                       "/timeout:90000", "+rfx",
                       lock.withLock { $0.dynamicResolution } ? "+dynamic-resolution" : "+smart-sizing"]
        #if RDP_DESKTOP_SELFTEST && !RDP_CERTIFICATE_PANEL_SELFTEST
        let options = baseOptions + ["/cert:deny"]
        #else
        let options = baseOptions
        #endif
        try sendBytes(Array((options.joined(separator: "\n") + "\n\n").utf8), to: writer)
        shutdown(writer, SHUT_WR)
        // Keep the existing framed session handshake. The parent owns the editable account now.
        try sendBytes(Self.loginPreamble(token: token, account: ""), to: events)
        var buffer = [UInt8](repeating: 0, count: RDPDesktopFrame.size)
        var offset = 0
        var seq: UInt32 = 0
        var approved = false
        while !isStopped {
            let n = buffer.withUnsafeMutableBytes { recv(events, $0.baseAddress!.advanced(by: offset), $0.count - offset, 0) }
            if n < 0 && errno == EINTR { continue }
            guard n > 0 else { throw RDPDesktopFailure.interrupted }
            offset += n
            guard offset == buffer.count else { continue }
            offset = 0
            guard let frame = RDPDesktopFrame(bytes: buffer), frame.attempt == token,
                  frame.sequence == seq + 1, frame.sequence <= 4096,
                  (frame.signal == .started) == (seq == 0) else { throw RDPDesktopFailure.invalid }
            seq = frame.sequence
            guard receive(frame.signal) else { throw RDPDesktopFailure.target }
            guard !isStopped else { throw CancellationError() }
            switch frame.signal {
            case .reviewCertificate:
                guard !approved, current(), engine.validProcess(pid),
                      let check = lock.withLock({ $0.check }) else { throw RDPDesktopFailure.certificate }
                let notice = try proof(credentials)
                do {
                    let action = try DispatchQueue.main.sync { try check.review(notice) }
                    try sendBytes([action], to: credentials)
                } catch { throw RDPDesktopFailure.certificate }
            case .confirmTarget:
                guard !approved, current() else { throw RDPDesktopFailure.target }
                approved = true
                guard engine.validProcess(pid) else { throw RDPDesktopFailure.unavailable }
                try sendBytes([1], to: events)
                try authenticate(request, socket: credentials) {
                    !self.isStopped && current() && engine.validProcess(pid)
                }
                shutdown(credentials, SHUT_RDWR)
            case .cancelled, .closed, .disconnected, .failure, .trustFailed, .rejected: return
            default: break
            }
        }
        throw CancellationError()
    }
}
#endif
