import Darwin
import Foundation

/// A single direct connection. No endpoint text from a file or a URL is passed through.
struct RDPConnectionRequest: Equatable, Sendable {
    enum Display: String, CaseIterable, Sendable {
        static let preferenceKey = "rdp.display.v1"
        static var preferred: Self {
            UserDefaults.standard.string(forKey: preferenceKey).flatMap(Self.init(rawValue:)) ?? .client
        }

        case client = "依 Windows App 設定"
        case window = "視窗"
        case fullScreen = "全螢幕"
    }

    enum InputError: LocalizedError {
        case hostname, port, account
        var errorDescription: String? {
            switch self {
            case .hostname: "請輸入主機名稱、IPv4 或 IPv6，連接埠請填在另一欄。"
            case .port: "連接埠須為 1 到 65535 的整數。"
            case .account: "請輸入帳號、網域\\帳號或帳號@網域，也可以留空。"
            }
        }
    }

    let host: String
    let port: Int
    let account: String
    let display: Display

    init(host: String, port: String, account: String, display: Display = .client) throws {
        self.host = try Self.address(host)
        guard (1...5).contains(port.utf8.count),
              port.utf8.allSatisfy({ (48...57).contains($0) }),
              let number = Int(port), (1...65535).contains(number) else { throw InputError.port }
        self.port = number
        let account = account.trimmingCharacters(in: CharacterSet(charactersIn: " "))
        guard Self.validAccount(account) else { throw InputError.account }
        self.account = account
        self.display = display
    }

    private static func address(_ input: String) throws -> String {
        var name = input.trimmingCharacters(in: CharacterSet(charactersIn: " "))
        guard (1...253).contains(name.utf8.count), name.utf8.allSatisfy({ (33...126).contains($0) })
        else { throw InputError.hostname }

        if name.contains(":") {
            if name.hasPrefix("["), name.hasSuffix("]") { name = String(name.dropFirst().dropLast()) }
            var bytes = in6_addr()
            guard inet_pton(AF_INET6, name, &bytes) == 1 else { throw InputError.hostname }
            return name
        }
        if name.allSatisfy({ $0.isNumber || $0 == "." }) {
            var bytes = in_addr()
            guard inet_pton(AF_INET, name, &bytes) == 1 else { throw InputError.hostname }
        } else if !validDomain(name) {
            throw InputError.hostname
        }
        return name
    }

    private static func validDomain(_ value: String) -> Bool {
        guard (1...253).contains(value.utf8.count) else { return false }
        return value.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { label in
            (1...63).contains(label.utf8.count) && !label.hasPrefix("-") && !label.hasSuffix("-")
                && label.utf8.allSatisfy { (65...90).contains($0) || (97...122).contains($0)
                    || (48...57).contains($0) || $0 == 45 }
        }
    }

    private static func validAccount(_ value: String) -> Bool {
        guard !value.isEmpty else { return true }
        guard value.utf8.count <= 256 else { return false }
        func user(_ s: String) -> Bool {
            let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: " ._-'$+"))
            return !s.isEmpty && !s.hasPrefix(" ") && !s.hasSuffix(" ")
                && s.unicodeScalars.allSatisfy { allowed.contains($0) }
        }
        if value.contains("\\") {
            let parts = value.components(separatedBy: "\\")
            return parts.count == 2 && (parts[0] == "." || validDomain(parts[0])) && user(parts[1])
        }
        if value.contains("@") {
            let parts = value.components(separatedBy: "@")
            return parts.count == 2 && user(parts[0]) && validDomain(parts[1])
        }
        return user(value)
    }

    var endpoint: String { host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)" }

    /// Keep inputs in data fields only. A generated document never includes a password,
    /// a gateway, an alternate shell, or a user-supplied list of properties.
    var document: Data {
        var fields = ["full address:s:\(endpoint)"]
        if !account.isEmpty { fields.append("username:s:\(account)") }
        switch display {
        case .client: break
        case .window: fields.append("screen mode id:i:1")
        case .fullScreen: fields.append("screen mode id:i:2")
        }
        fields += [
            "authentication level:i:2", "enablecredsspsupport:i:1",
            "prompt for credentials:i:1", "autoreconnection enabled:i:0",
            "gatewayusagemethod:i:0",
            "redirectclipboard:i:0", "redirectprinters:i:0", "redirectsmartcards:i:0",
            "redirectcomports:i:0", "redirectdrives:i:0", "drivestoredirect:s:",
            "devicestoredirect:s:", "camerastoredirect:s:", "usbdevicestoredirect:s:",
            "redirectlocation:i:0", "redirectwebauthn:i:0",
            "audiocapturemode:i:0", "audiomode:i:2"
        ]
        let text = fields.joined(separator: "\r\n") + "\r\n"
        return Data([0xff, 0xfe]) + text.data(using: .utf16LittleEndian)!
    }
}
