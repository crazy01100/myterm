import Foundation

/// One sheet owns the common fields. The per-service inputs are transient
/// and only the selected service can produce a record for its own store.
struct HostEditorDraft {
    enum Service: String, CaseIterable {
        case ssh = "SSH", rdp = "RDP"
        var defaultPort: String { self == .ssh ? "22" : "3389" }
    }

    private struct Login {
        var port: String
        var account: String
    }

    let isNew: Bool
    let originalRDP: RDPSelection?
    private(set) var service: Service
    var name: String
    var hostname: String {
        didSet { if hostname != oldValue { clearInput() } }
    }
    var groupID: UUID?
    var notes: String
    var ssh: HostProfile {
        didSet { if ssh.authenticationMethod != oldValue.authenticationMethod { clearInput() } }
    }
    private var sshLogin: Login
    private var rdpLogin: Login
    private let rdpID: UUID
    var password = ""
    var removeRDPPassword = false

    mutating func clearInput() {
        password = ""
        removeRDPPassword = false
    }

    var newRDPPassword: Data? {
        guard service == .rdp, hasDefaultUsername, !password.isEmpty, !removeRDPPassword else { return nil }
        return Data(password.utf8)
    }

    init(profile: HostProfile?, defaultGroupID: UUID? = nil, preferRDP: Bool = false) {
        let source = profile ?? HostProfile()
        isNew = profile == nil
        originalRDP = nil
        service = profile == nil && preferRDP ? .rdp : .ssh
        name = source.name
        hostname = source.hostname
        groupID = profile == nil ? defaultGroupID : source.groupID
        notes = source.notes
        ssh = source
        sshLogin = Login(port: String(source.port), account: source.username)
        rdpLogin = Login(port: Service.rdp.defaultPort, account: "")
        rdpID = UUID()
    }

    init(editing selection: RDPSelection) {
        let source = selection.profile
        isNew = false
        originalRDP = selection
        service = .rdp
        name = source.name
        hostname = source.hostname
        groupID = source.groupID
        notes = source.notes
        ssh = HostProfile()
        sshLogin = Login(port: Service.ssh.defaultPort, account: "")
        rdpLogin = Login(port: String(source.port), account: source.account)
        rdpID = source.id
    }

    mutating func select(_ next: Service) {
        guard isNew, service != next else { return }
        clearInput()
        service = next
    }

    var port: String {
        get { service == .ssh ? sshLogin.port : rdpLogin.port }
        set {
            if port != newValue { clearInput() }
            if service == .ssh { sshLogin.port = newValue } else { rdpLogin.port = newValue }
        }
    }

    var account: String {
        get { service == .ssh ? sshLogin.account : rdpLogin.account }
        set {
            if account != newValue { clearInput() }
            if service == .ssh { sshLogin.account = newValue } else { rdpLogin.account = newValue }
        }
    }

    var hasDefaultUsername: Bool {
        !account.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    var newSSHPassword: String? {
        guard service == .ssh, ssh.authenticationMethod == .password, hasDefaultUsername,
              !password.isEmpty else { return nil }
        return password
    }

    func sshProfile() throws -> HostProfile {
        guard service == .ssh else { throw RDPStoreError.changed }
        guard (1...5).contains(port.utf8.count), port.utf8.allSatisfy({ (48...57).contains($0) }),
              let number = Int(port), (1...65535).contains(number) else { throw HostValidationError.invalidPort }
        var result = ssh
        result.name = name
        result.hostname = hostname
        result.port = number
        result.username = account
        result.groupID = groupID
        result.notes = notes
        return result
    }

    func rdpProfile() throws -> RDPProfile {
        guard service == .rdp else { throw RDPStoreError.changed }
        let target = try RDPConnectionRequest(host: hostname, port: port, account: account)
        return RDPProfile(id: rdpID, name: name, hostname: target.host, port: target.port,
                          account: target.account, groupID: groupID, notes: notes)
    }
}
