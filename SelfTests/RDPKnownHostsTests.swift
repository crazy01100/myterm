#if MYTERM_SELF_TESTS && MYTERM_RDP_P4
import Foundation

@MainActor
private final class Prompt: LocalUserAuthenticating {
    var reply: ((Result<Void, LocalUserAuthenticationError>) -> Void)?
    func authenticate(_ completion: @escaping (Result<Void, LocalUserAuthenticationError>) -> Void) {
        reply = completion
    }
    func cancel() { reply = nil }
}

@main @MainActor
struct TrustTests {
    private static var count = 0
    private static func expect(_ test: Bool, line: Int = #line) {
        if !test { print("Failed local RDP trust check at line", line); exit(1) }
        count += 1
    }
    private static func rejects(_ run: () throws -> Void, line: Int = #line) {
        do { try run(); expect(false, line: line) } catch { count += 1 }
    }

    static func main() throws {
        typealias Vault = LocalSecretVaultStore
        let path = Vault.fileURLForTesting
        guard let id = Bundle.main.bundleIdentifier, id.hasPrefix("tw.local.MySSHClient.TrustTest."),
              UUID(uuidString: String(id.suffix(36))) != nil,
              ProcessInfo.processInfo.environment["MYTERM_SECRET_VAULT_KEYCHAIN_SERVICE"] == id,
              path.path.hasPrefix("/private/tmp/MyTerm-RDP-trust."), path.lastPathComponent == "fixture.enc",
              !FileManager.default.fileExists(atPath: path.path) else { throw RDPDesktopFailure.invalid }
        defer {
            Vault.resetForTesting()
            UserDefaults.standard.removePersistentDomain(forName: id)
        }

        func key(_ host: String, _ port: Int = 3389) throws -> RDPTrustKey {
            RDPTrustKey(try RDPConnectionRequest(host: host, port: String(port), account: ""))
        }
        let endpoint = try key("desk.example.invalid")
        let store = RDPKnownHosts()
        let scope = "fixture-one"
        let auth = Prompt()
        var live = true
        func attempt(_ target: RDPTrustKey = endpoint, _ owner: String = scope) throws -> RDPPeerCheck {
            try RDPPeerCheck(key: target, scope: owner, store: store, auth: auth, current: { live })
        }
        func row() throws -> RDPKnownHost {
            guard let item = try store.snapshot(scope).row(endpoint) else { throw RDPDesktopFailure.invalid }
            return item
        }
        let now = Int64(Date().timeIntervalSince1970)
        func frame(_ step: UInt8, _ identity: UInt8 = 97, eligible: UInt8 = 1, end: Int64? = nil) -> [UInt8] {
            var bytes = [step, eligible] + [UInt8](repeating: identity, count: 64)
            for date in [now - 60, end ?? now + 3600] {
                withUnsafeBytes(of: date.bigEndian) { bytes.append(contentsOf: $0) }
            }
            return bytes
        }
        func proof(_ step: UInt8, _ value: UInt8 = 97) throws -> RDPProof {
            try RDPProof(bytes: frame(step, value))
        }
        func decide(_ request: RDPPeerCheck, _ peer: RDPProof) -> Bool {
            var result = false
            request.authorize(peer) { result = (try? $0.get()) == true }
            return result && request.permitsDelivery()
        }

        expect(try key("DESK.example.INVALID") == endpoint)
        expect(try key("[2001:db8::1]") == key("2001:db8:0:0::1"))
        for input in [Array(frame(1).dropLast()), frame(0), frame(1, 120), frame(1, eligible: 2), frame(8)] {
            rejects { _ = try RDPProof(bytes: input) }
        }
        let first = try proof(1)
        let remember = try proof(6)
        let once = try attempt()
        expect(try once.review(first) == 3)
        expect(try decide(once, proof(5)))
        expect(try store.snapshot(scope).records.isEmpty)
        let restricted = try attempt()
        expect(try restricted.review(proof(2)) == 1)
        expect(!decide(restricted, remember))
        let expired = try attempt()
        expect(try expired.review(RDPProof(bytes: frame(1, end: now - 1))) == 1)
        expect(!decide(expired, remember))
        let changed = try attempt()
        expect(try changed.review(first) == 3)
        rejects { _ = try changed.review(first) }
        expect(try !decide(changed, proof(5,98)))
        expect(try !decide(attempt(), remember))
        for error in [LocalUserAuthenticationError.denied, .cancelled, .unavailable] {
            let denied = try attempt()
            expect(try denied.review(first) == 3)
            denied.authorize(remember) { _ in }
            auth.reply?(.failure(error))
            expect(try !denied.permitsDelivery() && store.snapshot(scope).records.isEmpty)
        }
        let pending = try attempt()
        expect(try pending.review(first) == 3)
        pending.authorize(remember) { _ in }
        live = false
        auth.reply?(.success(()))
        expect(try store.snapshot(scope).records.isEmpty)
        live = true
        let stale = try attempt()
        let accepted = try attempt()
        expect(try accepted.review(first) == 3)
        accepted.authorize(remember) { _ in }
        expect(!accepted.permitsDelivery())
        auth.reply?(.success(()))
        expect(accepted.permitsDelivery())
        do {
            Vault.clearCachedRootKeyForTesting()
            let disk = try Data(contentsOf: path)
            expect(disk.range(of: Data(endpoint.host.utf8)) == nil)
            expect(disk.range(of: Data(first.peer.hash.utf8)) == nil)
            expect(try RDPKnownHosts().snapshot(scope).row(endpoint)?.peer == first.peer)
        }
        rejects { _ = try stale.review(first) }
        for other in [try key("desk.example.invalid", 3390), try key("alias.invalid"), try key("192.0.2.88")] {
            expect(try attempt(other).review(first) == 3)
        }
        expect(try attempt(endpoint, "local").review(first) == 3)
        let same = try attempt()
        expect(try same.review(first) == 2)
        expect(try decide(same, proof(7)))
        let original = try row()
        try store.apply(.block, to: original, scope: scope)
        expect(!same.permitsDelivery())
        rejects { _ = try attempt() }
        rejects { try store.apply(.forget, to: row(), scope: scope) }
        try store.apply(.unblock, to: row(), scope: scope)
        rejects { try store.apply(.forget, to: original, scope: scope) }
        let system = try RDPProof(bytes: frame(4, 98, eligible: 0))
        expect(try !decide(attempt(), system))
        expect(try row().pending == system.peer)
        rejects { try store.apply(.forget, to: row(), scope: scope) }
        rejects { _ = try attempt().review(first) }
        try store.apply(.rotate, to: row(), scope: scope)
        expect(try row().requiresReconnect)
        expect(try decide(attempt(), system))
        expect(try row().peer == system.peer)
        rejects { _ = try attempt().review(first) }
        expect(try row().pending == nil)
        let alternate = try key("alt.invalid")
        let other = try attempt(alternate)
        expect(try other.review(first) == 3)
        other.authorize(remember) { _ in }
        auth.reply?(.success(()))
        guard let second = try store.snapshot(scope).row(alternate) else { throw RDPDesktopFailure.invalid }
        try store.apply(.forget, to: second, scope: scope)
        expect(try store.snapshot(scope).row(alternate) == nil)
        expect(try attempt(alternate).review(first) == 3)
        expect(try row().peer == system.peer)
        let later = try attempt(alternate)
        expect(try later.review(first) == 3)
        later.authorize(remember) { _ in }
        try store.apply(.block, to: row(), scope: scope)
        auth.reply?(.success(()))
        expect(!later.permitsDelivery())
        expect(try store.snapshot(scope).row(alternate) == nil)
        try store.apply(.unblock, to: row(), scope: scope)
        try Vault.compareAndSave(Data([1]), replacing: nil, service: id, account: scope)
        rejects { try Vault.compareAndSave(Data([2]), replacing: nil, service: id, account: scope) }
        expect(try Vault.data(service: id, account: scope) == Data([1]))
        let blockedWrite = try attempt()
        try Vault.corruptAuthenticationTagForTesting()
        rejects { _ = try attempt() }
        rejects { _ = try blockedWrite.review(first) }
        Vault.deleteRootKeyForTesting()
        rejects { _ = try store.snapshot(scope) }
        Vault.resetForTesting()
        rejects { _ = try store.snapshot(scope) }
        print(count, "RDP trust checks passed")
    }
}
#endif
