import Foundation

@main
struct HostEditorTests {
    static func main() throws {
        var passed = 0
        func check(_ condition: Bool, _ name: String) {
            guard condition else { fatalError("FAIL: \(name)") }
            passed += 1
            print("PASS: \(name)")
        }

        let group = UUID()
        var draft = HostEditorDraft(profile: nil, defaultGroupID: group)
        check(draft.isNew && draft.service == .ssh && draft.port == "22", "SSH default")
        check(draft.groupID == group && draft.account.isEmpty, "default group and empty account")
        draft.name = "Lab"
        draft.hostname = "lab.invalid"
        draft.notes = "Example"
        draft.port = "2222"
        draft.account = "ops"
        draft.ssh.privateKeyPath = "/synthetic/private-key"
        draft.ssh.algorithmMode = .custom
        draft.ssh.customAlgorithms.ciphers = "example-cipher"
        draft.password = "synthetic-only"
        check(draft.newSSHPassword == "synthetic-only", "password for matching SSH target")
        draft.select(.rdp)
        check(draft.port == "3389" && draft.account.isEmpty, "first RDP switch")
        check(draft.name == "Lab" && draft.hostname == "lab.invalid" &&
              draft.groupID == group && draft.notes == "Example", "stable common fields")
        check(draft.password.isEmpty && draft.newSSHPassword == nil, "switch clears pending password")
        check((try? draft.sshProfile()) == nil, "RDP cannot produce SSH record")
        draft.account = "DOMAIN\\tester"
        draft.port = "3391"
        draft.name = "New Lab"
        let rdp = try draft.rdpProfile().validated()
        check(rdp.port == 3391 && rdp.account == "DOMAIN\\tester", "domain user and custom port")
        let encoded = try JSONEncoder().encode(rdp)
        let fields = try JSONSerialization.jsonObject(with: encoded) as! [String: Any]
        check(Set(fields.keys) == ["id", "name", "hostname", "account", "port", "groupID", "notes"],
              "unchanged RDP fields without credentials or platform")
        check(!String(decoding: encoded, as: UTF8.self).contains("synthetic"), "no SSH secret or key path")
        draft.select(.ssh)
        check(draft.name == "New Lab" && draft.port == "2222" && draft.account == "ops", "restore SSH draft")
        check(draft.newSSHPassword == nil && (try? draft.rdpProfile()) == nil, "no password replay or RDP save")
        let ssh = try draft.sshProfile().validated()
        check(ssh.name == rdp.name && ssh.groupID == group && ssh.port == 2222 &&
              ssh.notes == rdp.notes && ssh.username == "ops", "save shared fields to SSH")
        check(ssh.customAlgorithms.ciphers == "example-cipher" && ssh.privateKeyPath == "/synthetic/private-key",
              "preserve SSH options")
        draft.select(.rdp)
        check(try draft.rdpProfile().validated() == rdp, "round trip preserves RDP draft and identity")
        draft.port = draft.service.defaultPort
        check(draft.port == "3389", "restore RDP default")
        draft.port = ""
        draft.select(.ssh)
        check(draft.port == "2222", "RDP reset does not change SSH")
        draft.select(.rdp)
        check(draft.port.isEmpty && (try? draft.rdpProfile()) == nil, "incomplete RDP port cannot save")
        draft.select(.ssh)
        for bad in ["", "0", "65536", "-1", "2,222", "22.5", "abc"] {
            draft.port = bad
            check((try? draft.sshProfile()) == nil, "invalid SSH port \(bad.debugDescription)")
        }
        draft.port = "65535"
        check(try draft.sshProfile().port == 65535, "maximum port")
        draft.password = "synthetic-only"
        draft.hostname = "other.invalid"
        check(draft.password.isEmpty, "host change clears password")
        draft.password = "synthetic-only"
        draft.port = "22"
        check(draft.password.isEmpty, "port change clears password")
        draft.password = "synthetic-only"
        draft.account = "new"
        check(draft.password.isEmpty, "account change clears password")
        draft.password = "synthetic-only"
        draft.ssh.authenticationMethod = .privateKey
        check(draft.password.isEmpty && draft.newSSHPassword == nil, "key selection clears password")
        draft.ssh.authenticationMethod = .password
        draft.account = ""
        draft.password = "synthetic-only"
        check(draft.newSSHPassword == nil, "no password without an SSH username")
        draft.account = "DOMAIN\\tester"
        check((try? draft.sshProfile().validated()) == nil, "keep SSH username validation")
        var filtered = HostEditorDraft(profile: nil, defaultGroupID: group, preferRDP: true)
        check(filtered.service == .rdp && filtered.port == "3389" && filtered.groupID == group, "RDP filter defaults")
        filtered.hostname = "[2001:db8::1]"
        check(try filtered.rdpProfile().endpoint == "[2001:db8::1]:3389", "RDP IPv6")
        filtered.select(.ssh)
        check(filtered.port == "22" && filtered.account.isEmpty, "first SSH switch")
        var editingSSH = HostEditorDraft(profile: ssh, preferRDP: true)
        editingSSH.select(.rdp)
        check(try !editingSSH.isNew && editingSSH.service == .ssh && editingSSH.sshProfile() == ssh,
              "edit existing SSH without converting or resetting")
        let selected = RDPSelection(profile: rdp, generation: UUID(), version: UUID())
        var editingRDP = HostEditorDraft(editing: selected)
        editingRDP.select(.ssh)
        check(!editingRDP.isNew && editingRDP.service == .rdp && editingRDP.originalRDP == selected,
              "RDP editing preserves account and version guards")
        check(try editingRDP.rdpProfile() == rdp, "edit existing RDP without converting or resetting")
        var secure = HostEditorDraft(profile: nil, preferRDP: true)
        secure.password = "test"
        check(secure.newRDPPassword == nil, "no binding without a Windows login")
        secure.account = "LAB\\user"
        secure.password = "  fixture  "
        check(secure.newRDPPassword == Data("  fixture  ".utf8) && secure.newSSHPassword == nil,
              "RDP retains intentional whitespace and cannot feed SSH")
        secure.port = "3390"
        check(secure.newRDPPassword == nil, "RDP port edit clears the transient password")
        secure.password = "temporary"
        secure.select(.ssh)
        check(secure.password.isEmpty && secure.newRDPPassword == nil, "switching to SSH discards RDP password")
        print("Host editor: \(passed) checks passed")
    }
}
