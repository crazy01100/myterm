#if MYTERM_RDP_P4
import AppKit

struct RDPDesktopCredentials {
    let account: String
    var password: Data

    mutating func erase() { password.resetBytes(in: password.indices) }

    /// The entire bounded message is supplied once to the private peer, never to argv or a log.
    func packet(for request: RDPConnectionRequest) throws -> Data {
        let login = try RDPConnectionRequest(host: request.host, port: String(request.port), account: account)
        guard !login.account.isEmpty, !password.isEmpty, password.count <= 4096,
              !password.contains(0) else { throw RDPDesktopFailure.invalid }
        let parts = login.account.components(separatedBy: "\\")
        let user = Data((parts.last ?? "").utf8)
        let domain = parts.count == 2 ? Data(parts[0].utf8) : Data()
        var data = Data(capacity: 7 + user.count + domain.count + password.count)
        data.append(1)
        for count in [user.count, domain.count, password.count] {
            data.append(UInt8(count >> 8))
            data.append(UInt8(truncatingIfNeeded: count))
        }
        data.append(user)
        data.append(domain)
        data.append(password)
        return data
    }
}

enum RDPDesktopTitle {
    static func make(_ request: RDPConnectionRequest, name: String, duplicate: Bool = false) -> String {
        let clean = String(name.unicodeScalars.filter {
            !CharacterSet.controlCharacters.contains($0) && !CharacterSet.newlines.contains($0)
                && $0.properties.generalCategory != .format
        }).trimmingCharacters(in: .whitespacesAndNewlines)
        var label = ""
        for character in clean.prefix(72) {
            guard label.utf8.count + character.utf8.count <= 240 else { break }
            label.append(character)
        }
        let host = request.port == 3389 ? request.host : request.endpoint
        if label.isEmpty || label == request.host { label = host }
        else if duplicate { label += " (\(host))" }
        else if request.port != 3389 { label += ":\(request.port)" }
        return label + " — MyTerm · RDP"
    }
}

/// A sheet belongs to one originating window. A queued sheet cannot migrate
/// to the next active window or survive cancellation of the corresponding worker.
@MainActor
final class RDPDesktopLogin: NSObject {
    typealias Reply = (Result<RDPDesktopCredentials?, Error>) -> Void
    private weak var parent: NSWindow?
    private let request: RDPConnectionRequest
    private let title: String
    private let saved: (String) throws -> Data?
    private var dialog: NSAlert?
    private var reply: Reply?
    private var closed: NSObjectProtocol?
    private var secure: NSSecureTextField?
    private var ended = false

    init(parent: NSWindow?, request: RDPConnectionRequest, title: String,
         saved: @escaping (String) throws -> Data?) {
        self.parent = parent
        self.request = request
        self.title = title
        self.saved = saved
    }

    func begin(peer: String, completion: @escaping Reply) {
        guard !ended, reply == nil, let parent, parent.isVisible else {
            completion(.failure(RDPDesktopFailure.target))
            return
        }
        reply = completion
        do {
            if let secret = try saved(peer) {
                finish(.success(.init(account: request.account, password: secret)))
                return
            }
        } catch { finish(.failure(error)); return }

        let alert = NSAlert()
        dialog = alert
        alert.messageText = "登入遠端桌面"
        alert.informativeText = "\(title)\n\(request.endpoint)"
        let connect = alert.addButton(withTitle: "連線")
        let cancel = alert.addButton(withTitle: "取消")
        cancel.keyEquivalent = "\u{1b}"
        let user = NSTextField(string: request.account)
        user.placeholderString = "帳號"
        user.setAccessibilityLabel("帳號")
        let password = NSSecureTextField()
        password.placeholderString = "密碼"
        password.setAccessibilityLabel("密碼")
        secure = password
        let fields = NSStackView(views: [user, password])
        fields.orientation = .vertical
        fields.alignment = .width
        fields.spacing = 10
        for field in [user, password] {
            field.controlSize = .large
            field.lineBreakMode = .byTruncatingTail
            field.isAutomaticTextCompletionEnabled = false
            field.allowsEditingTextAttributes = false
            field.widthAnchor.constraint(equalToConstant: 316).isActive = true
        }
        fields.frame.size = fields.fittingSize
        alert.accessoryView = fields
        user.nextKeyView = password
        password.nextKeyView = connect
        alert.window.initialFirstResponder = request.account.isEmpty ? user : password
        closed = NotificationCenter.default.addObserver(forName: NSWindow.willCloseNotification,
            object: parent, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.cancel() }
            }
        NSApp.activate()
        parent.makeKeyAndOrderFront(nil)
        alert.beginSheetModal(for: parent) { [weak self] response in
            guard let self, !self.ended else { return }
            guard response == .alertFirstButtonReturn else { self.cancel(); return }
            self.finish(.success(.init(account: user.stringValue, password: Data(password.stringValue.utf8))))
        }
    }

    func cancel() { finish(.success(nil)) }

    private func finish(_ result: Result<RDPDesktopCredentials?, Error>) {
        guard !ended else { return }
        ended = true
        if let closed { NotificationCenter.default.removeObserver(closed) }
        closed = nil
        if let field = secure {
            field.currentEditor()?.string = ""
            field.stringValue = ""
        }
        if let sheet = dialog?.window, let host = sheet.sheetParent { host.endSheet(sheet) }
        dialog = nil
        secure = nil
        let deliver = reply
        reply = nil
        deliver?(result)
    }
}
#endif
