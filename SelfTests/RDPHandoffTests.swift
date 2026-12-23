import Foundation

/// Synthetic inputs only. --inspect-client additionally checks the signature and
/// document support of installed copies. It never opens a document or a connection.
@main
enum RDPHandoffTests {
    @MainActor static func main() async throws {
        var count = 0
        func check(_ ok: Bool, _ test: String) {
            guard ok else { fatalError("Failed: \(test)") }
            count += 1
        }
        func request(_ host: String = "rdp-demo.invalid", _ port: String = "3389",
                     _ user: String = "") throws -> RDPConnectionRequest {
            try RDPConnectionRequest(host: host, port: port, account: user)
        }
        let demo = try request()
        check(demo.endpoint == "rdp-demo.invalid:3389", "DNS target")
        check(try request("192.0.2.5", "3390").endpoint == "192.0.2.5:3390", "custom port")
        check(try request("2001:db8::3").endpoint == "[2001:db8::3]:3389", "IPv6")
        check(try request("[2001:db8::3]").endpoint == "[2001:db8::3]:3389", "bracketed IPv6")
        check((try? request("desktop", "3389", "測試組\\tester")) == nil, "unsupported domain not silently rewritten")
        for value in ["", "Admin", "TEST\\tester", "tester@example.invalid", ".\\Local", "測試帳號"] {
            let data = try request("desktop", "3389", value).document
            check(data.prefix(2) == Data([0xff, 0xfe]), "encoding")
            let lines = String(data: data.dropFirst(2), encoding: .utf16LittleEndian)?
                .components(separatedBy: "\r\n") ?? []
            check(lines.first == "full address:s:desktop:3389", "exact endpoint")
            check(lines.filter { $0.hasPrefix("username:") } ==
                  (value.isEmpty ? [] : ["username:s:" + value]), "exact account")
            check(!lines.contains(where: { $0.hasPrefix("password") || $0.hasPrefix("alternate shell") }),
                  "no password or shell")
            check(lines.filter { $0.lowercased().hasPrefix("authentication level:") } == ["authentication level:i:2"],
                  "server identity warning and user choice, without conflicting overrides")
            check(lines.contains("enablecredsspsupport:i:1"), "CredSSP support retained")
            check(lines.contains("prompt for credentials:i:1") && lines.contains("autoreconnection enabled:i:0"),
                  "interactive sign-in without automatic retry")
            for key in ["redirectclipboard", "redirectdrives", "redirectprinters", "redirectsmartcards", "audiocapturemode"] {
                check(lines.contains(key + ":i:0"), "local resources disabled")
            }
        }
        for display in RDPConnectionRequest.Display.allCases {
            let data = try RDPConnectionRequest(host: "desktop", port: "3389", account: "", display: display).document
            let lines = String(data: data.dropFirst(2), encoding: .utf16LittleEndian)?
                .components(separatedBy: "\r\n") ?? []
            let choice = lines.filter { $0.hasPrefix("screen mode") }
            switch display {
            case .client: check(choice.isEmpty, "no override for client default")
            case .window: check(choice == ["screen mode id:i:1"], "window mode")
            case .fullScreen: check(choice == ["screen mode id:i:2"], "fullscreen mode")
            }
            check(lines.contains("gatewayusagemethod:i:0"), "explicit direct connection")
            check(lines.contains("drivestoredirect:s:") && lines.contains("camerastoredirect:s:"),
                  "no disk or camera selection")
        }
        for name in ["", " host name", "bad:3389", "[]", "-bad", "bad..example", "999.0.0.2", "name\n", "user@host"] {
            check((try? request(name)) == nil, "invalid host")
        }
        for port in ["0", "65536", "-1", "", "+33", " 22", "33.00"] {
            check((try? request("server", port)) == nil, "invalid port")
        }
        for account in ["test\\", "\\a", "x@y@z", "test\\x@y", "user\n", "user\rname", "a:b"] {
            check((try? request("server", "3389", account)) == nil, "invalid account")
        }
        let fm = FileManager.default
        let tmp = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try fm.createDirectory(at: tmp, withIntermediateDirectories: false)
        defer { try? fm.removeItem(at: tmp) }
        let files = RDPHandoffFiles(parent: tmp)
        let a = try files.create(demo)
        let b = try files.create(demo)
        func mode(_ url: URL) throws -> Int {
            (try fm.attributesOfItem(atPath: url.path)[.posixPermissions] as? NSNumber)?.intValue ?? -1
        }
        check(try mode(files.directory) == 0o700, "private directory")
        check(try mode(a) == 0o600, "private file")
        check(a != b && !a.lastPathComponent.contains(demo.host), "unique anonymous name")
        check(try Data(contentsOf: a) == demo.document, "file contents")
        check(files.remove(b) && !fm.fileExists(atPath: b.path), "immediate cleanup")
        let other = files.directory.appendingPathComponent("unrelated.rdp")
        try Data().write(to: other)
        let link = files.directory.appendingPathComponent(UUID().uuidString + ".rdp")
        try fm.createSymbolicLink(at: link, withDestinationURL: other)
        files.sweep()
        check(fm.fileExists(atPath: a.path), "active lease")
        files.sweep(now: .now.addingTimeInterval(RDPHandoffFiles.lifetime + 5))
        check(!fm.fileExists(atPath: a.path), "expire stale launch")
        check(fm.fileExists(atPath: other.path) && fm.fileExists(atPath: link.path), "leave unrelated items alone")
        check(!files.remove(other), "reject unknown name")
        let redirected = RDPHandoffFiles(parent: files.directory)
        try fm.createSymbolicLink(at: redirected.directory, withDestinationURL: tmp)
        check((try? redirected.create(demo)) == nil, "reject redirected directory")
        print("RDP handoff: \(count) checks passed")
        if CommandLine.arguments.contains("--inspect-client") {
            let clients = await WindowsAppClient.discover()
            print("Verified installed clients: \(clients.count)")
            for client in clients { print("\(client.url.lastPathComponent) \(client.version) (\(client.build))") }
            if clients.isEmpty {
                print("No verified Windows App visible to this process. Check the logged-in desktop session.")
                exit(1)
            }
        }
    }
}
