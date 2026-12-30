#if MYTERM_RDP_P4
import Combine
import CryptoKit
import Darwin
import Foundation

struct RDPTrustKey: Hashable, Codable {
    let host: String
    let port: Int
    let kind: String

    init(_ target: RDPConnectionRequest) {
        port = target.port
        var v6 = in6_addr()
        var v4 = in_addr()
        if inet_pton(AF_INET6, target.host, &v6) == 1 {
            var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            inet_ntop(AF_INET6, &v6, &buffer, socklen_t(INET6_ADDRSTRLEN))
            host = String(cString: buffer)
            kind = "ipv6"
        } else {
            host = target.host.lowercased()
            kind = inet_pton(AF_INET, target.host, &v4) == 1 ? "ipv4" : "dns"
        }
    }

    var label: String { kind == "ipv6" ? "[\(host)]:\(port)" : "\(host):\(port)" }
    var valid: Bool {
        guard let target = try? RDPConnectionRequest(host: host, port: String(port), account: "")
        else { return false }
        return Self(target) == self
    }
}

struct RDPPeer: Codable, Equatable {
    let hash: String
    let start, end: Int64
    let selfSigned: Bool

    static func validHash(_ value: String) -> Bool {
        value.utf8.count == 64 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }
    var wellFormed: Bool {
        Self.validHash(hash) && start >= -62_135_596_800 && end <= 253_402_300_799 && start < end
    }
    var current: Bool {
        let now = Int64(Date().timeIntervalSince1970)
        return wellFormed && start <= now && now < end
    }
}

/// Exactly one peer proof per verification event, on the private credential socket.
struct RDPProof {
    enum Step: UInt8 { case review = 1, restricted, system = 4, once, remember, matched }
    let step: Step
    let peer: RDPPeer

    init(bytes: [UInt8]) throws {
        guard bytes.count == 82, let step = Step(rawValue: bytes[0]), bytes[1] <= 1,
              let hash = String(bytes: bytes[2..<66], encoding: .ascii) else { throw RDPDesktopFailure.certificate }
        func seconds(_ start: Int) -> Int64 {
            Int64(bitPattern: bytes[start..<start+8].reduce(UInt64(0)) { $0 << 8 | UInt64($1) })
        }
        self.step = step
        peer = RDPPeer(hash: hash.lowercased(), start: seconds(66), end: seconds(74), selfSigned: bytes[1] == 1)
        guard peer.wellFormed else { throw RDPDesktopFailure.certificate }
    }
}

struct RDPKnownHost: Codable, Identifiable, Equatable {
    let id: RDPTrustKey
    var peer: RDPPeer
    var revision = UUID()
    var blocked = false
    var pending: RDPPeer?
    var requiresReconnect = false
    var retired = Set<String>()

    var replaceable: Bool {
        guard !blocked, let pending else { return false }
        return pending.current && !retired.contains(pending.hash)
    }
    var valid: Bool {
        id.valid && peer.wellFormed && retired.allSatisfy(RDPPeer.validHash) &&
        !retired.contains(peer.hash) && (!requiresReconnect || pending != nil) &&
        (pending.map { $0.wellFormed && $0.hash != peer.hash && !retired.contains($0.hash) } ?? true)
    }
}

@MainActor
final class RDPKnownHosts: ObservableObject {
    enum Change: String, Identifiable {
        case block = "封鎖", unblock = "解除封鎖", forget = "忘記", rotate = "核對並更換"
        var id: String { rawValue }
    }
    struct Snapshot {
        let data: Data?
        let records: [RDPKnownHost]
        func row(_ key: RDPTrustKey) -> RDPKnownHost? { records.first { $0.id == key } }
    }
    private struct Archive: Codable {
        let version: Int
        let partition: String
        let revision: UUID
        let records: [RDPKnownHost]
    }
    static let shared = RDPKnownHosts()
    let changed = PassthroughSubject<(String, RDPTrustKey), Never>()
    private let service = "MyTerm.RDP.KnownHosts.v1"
    #if RDP_DESKTOP_SELFTEST
    var storage: [String: Data] = [:]
    var unavailable = false
    #endif

    private func partition(_ scope: String) throws -> String {
        guard !scope.isEmpty else { throw RDPDesktopFailure.certificate }
        #if RDP_DESKTOP_SELFTEST
        let app = "fixture"
        #else
        guard let app = Bundle.main.bundleIdentifier else { throw RDPDesktopFailure.certificate }
        #endif
        return Data(SHA256.hash(data: Data("\(app)\0RDP\0\(scope)".utf8))).base64EncodedString()
    }

    func snapshot(_ scope: String) throws -> Snapshot {
        let key = try partition(scope)
        #if RDP_DESKTOP_SELFTEST
        guard !unavailable else { throw RDPDesktopFailure.certificate }
        let data = storage[key]
        #else
        let data = try LocalSecretVaultStore.data(service: service, account: key)
        // Missing data after first use must not reset trust to first contact.
        if data == nil && UserDefaults.standard.bool(forKey: service + "." + key) {
            throw RDPDesktopFailure.certificate
        }
        #endif
        guard let data else { return Snapshot(data: nil, records: []) }
        let archive = try JSONDecoder().decode(Archive.self, from: data)
        guard archive.version == 1, archive.partition == key, archive.records.allSatisfy(\.valid),
              Set(archive.records.map(\.id)).count == archive.records.count
        else { throw RDPDesktopFailure.certificate }
        return Snapshot(data: data, records: archive.records)
    }

    @discardableResult
    fileprivate func commit(_ value: RDPKnownHost?, key: RDPTrustKey, scope: String,
                            expected: Snapshot) throws -> Snapshot {
        let account = try partition(scope)
        var rows = expected.records.filter { $0.id != key }
        if var value {
            guard value.valid, value.id == key else { throw RDPDesktopFailure.certificate }
            value.revision = UUID()
            rows.append(value)
        }
        let data = try JSONEncoder().encode(Archive(version: 1, partition: account, revision: UUID(), records: rows))
        #if RDP_DESKTOP_SELFTEST
        guard !unavailable, storage[account] == expected.data else { throw RDPDesktopFailure.certificate }
        storage[account] = data
        #else
        try LocalSecretVaultStore.compareAndSave(data, replacing: expected.data, service: service, account: account)
        UserDefaults.standard.set(true, forKey: service + "." + account)
        #endif
        let verified = try snapshot(scope)
        guard verified.data == data else { throw RDPDesktopFailure.certificate }
        changed.send((scope, key))
        return verified
    }

    // Both the visible row and its revision must survive the authentication prompt.
    func apply(_ action: Change, to record: RDPKnownHost, scope: String) throws {
        let saved = try snapshot(scope)
        guard var row = saved.row(record.id), row == record else { throw RDPDesktopFailure.certificate }
        switch action {
        case .block where !row.blocked: row.blocked = true
        case .unblock where row.blocked: row.blocked = false
        case .rotate where row.replaceable && !row.requiresReconnect: row.requiresReconnect = true
        case .forget where !row.blocked && row.pending == nil: break
        default: throw RDPDesktopFailure.certificate
        }
        try commit(action == .forget ? nil : row, key: row.id, scope: scope, expected: saved)
    }
}

/// One attempt, one partition, one credential handoff. Re-read the encrypted
/// snapshot across every interaction with the helper or the user.
@MainActor
final class RDPPeerCheck {
    enum Review: UInt8 { case onceOnly = 1, matched, offerRemember }
    let key: RDPTrustKey
    let scope: String
    private let store: RDPKnownHosts
    private let auth: LocalUserAuthenticating
    private let current: () -> Bool
    private var snapshot: RDPKnownHosts.Snapshot
    private var warning: (RDPPeer, Review)?
    private var completed = false
    private var cancelled = false
    private var accepted: RDPPeer?
    private var requiresValidity = false

    init(key: RDPTrustKey, scope: String, store: RDPKnownHosts, auth: LocalUserAuthenticating,
         current: @escaping () -> Bool) throws {
        self.key = key
        self.scope = scope
        self.store = store
        self.auth = auth
        self.current = current
        do { snapshot = try store.snapshot(scope) }
        catch { throw RDPDesktopFailure.certificate }
        guard snapshot.row(key)?.blocked != true else { throw RDPDesktopFailure.certificate }
    }

    func cancel() {
        cancelled = true
        auth.cancel()
    }

    private func verifyVersion() throws {
        guard !cancelled, current(), try store.snapshot(scope).data == snapshot.data else {
            throw RDPDesktopFailure.certificate
        }
    }

    private func matches(_ peer: RDPPeer, eligible: Bool) throws -> Bool {
        try verifyVersion()
        guard var row = snapshot.row(key) else { return false }
        guard !row.blocked, !row.retired.contains(peer.hash), eligible, peer.current
        else { throw RDPDesktopFailure.certificate }
        if row.peer == peer {
            guard row.pending == nil else { throw RDPDesktopFailure.certificate }
            return true
        }
        if row.pending == peer && row.requiresReconnect { return true }
        // Never accept a changed certificate on this attempt, even if FreeRDP
        // already trusts its chain. Replacing a proposal revokes prior consent.
        if row.pending != peer {
            row.pending = peer
            row.requiresReconnect = false
            try store.commit(row, key: key, scope: scope, expected: snapshot)
        }
        throw RDPDesktopFailure.certificate
    }

    func review(_ proof: RDPProof) throws -> UInt8 {
        guard !completed, warning == nil, proof.step == .review || proof.step == .restricted else {
            throw RDPDesktopFailure.certificate
        }
        let peer = proof.peer
        let eligible = proof.step == .review && peer.selfSigned && peer.current
        let known = try matches(peer, eligible: eligible)
        let choice: Review = known ? .matched : (eligible ? .offerRemember : .onceOnly)
        warning = (peer, choice)
        return choice.rawValue
    }

    func authorize(_ proof: RDPProof, completion: @escaping (Result<Bool, Error>) -> Void) {
        let peer = proof.peer
        do {
            guard !completed else { throw RDPDesktopFailure.certificate }
            completed = true
            if let (seen, option) = warning {
                guard seen == peer else { throw RDPDesktopFailure.certificate }
                switch (option, proof.step) {
                case (.matched, .matched), (.offerRemember, .remember),
                     (.offerRemember, .once), (.onceOnly, .once): break
                default: throw RDPDesktopFailure.certificate
                }
            } else if proof.step != .system { throw RDPDesktopFailure.certificate }

            let known = try matches(peer, eligible: proof.step == .system || peer.selfSigned)
            if proof.step == .remember {
                guard !known, peer.current, peer.selfSigned else { throw RDPDesktopFailure.certificate }
                auth.authenticate { [weak self] result in
                    guard let self, !self.cancelled else { return }
                    do {
                        if case .failure(.cancelled) = result { completion(.success(false)); return }
                        try result.get()
                        try self.verifyVersion()
                        guard peer.current else { throw RDPDesktopFailure.certificate }
                        self.snapshot = try self.store.commit(RDPKnownHost(id: self.key, peer: peer),
                            key: self.key, scope: self.scope, expected: self.snapshot)
                        self.accepted = peer
                        self.requiresValidity = true
                        completion(.success(true))
                    } catch { completion(.failure(RDPDesktopFailure.certificate)) }
                }
                return
            }
            if known, var row = snapshot.row(key), row.requiresReconnect {
                guard row.pending == peer else { throw RDPDesktopFailure.certificate }
                row.retired.insert(row.peer.hash)
                row.peer = peer
                row.pending = nil
                row.requiresReconnect = false
                snapshot = try store.commit(row, key: key, scope: scope, expected: snapshot)
            }
            accepted = peer
            requiresValidity = known
            completion(.success(true))
        } catch { completion(.failure(RDPDesktopFailure.certificate)) }
    }

    func permitsDelivery() -> Bool {
        guard let accepted, !requiresValidity || accepted.current else { return false }
        do { try verifyVersion(); return true } catch { return false }
    }
}
#endif
