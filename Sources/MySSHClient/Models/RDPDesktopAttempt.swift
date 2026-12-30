#if MYTERM_RDP_P4
import Foundation

// One instance per attempt. The session owner allocates a fresh ID and a new
// private socket for each child. Never reuse a completed attempt.
enum RDPDesktopSignal: UInt8, CaseIterable {
    case started = 1, activated, active, inactive, ready
    case logon, longLogon, plainLogon, extended, warning
    case rejected, failure, cancelled, closed, disconnected, trustFailed, resized, metal, software, fullscreen, windowed, confirmTarget, reviewCertificate
}

struct RDPDesktopFrame {
    static let size = 24
    let attempt: UUID
    let sequence: UInt32
    let signal: RDPDesktopSignal

    init(_ id: UUID, _ seq: UInt32, _ event: RDPDesktopSignal) {
        attempt = id; sequence = seq; signal = event
    }

    init?(bytes: [UInt8]) {
        guard bytes.count == Self.size, bytes.prefix(3).elementsEqual([82,68,1]),
              let event = RDPDesktopSignal(rawValue: bytes[3]) else { return nil }
        let seq = bytes[4..<8].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        guard seq > 0 else { return nil }
        var id = UUID().uuid
        withUnsafeMutableBytes(of: &id) { $0.copyBytes(from: bytes[8...]) }
        self.init(UUID(uuid: id), seq, event)
    }
}

struct RDPDesktopAttempt {
    enum End: String { case rejected, failed, cancelled, closed, disconnected, invalidStream, trustFailed }
    enum Login: String { case pending, unconfirmed, confirmed }
    let id: UUID
    private(set) var terminal: End?
    private(set) var confirmed = false
    private(set) var position: UInt32 = 0
    private var activated = false
    private var active = false
    private var ready = false
    private var notified = false

    var permitsTextTransfer: Bool {
        confirmed && activated && active && ready && terminal == nil
    }

    init(id: UUID = UUID()) { self.id = id }

    var login: Login {
        if confirmed { return .confirmed }
        return ready || terminal != nil ? .unconfirmed : .pending
    }

    mutating func end(_ reason: End) {
        if terminal == nil { terminal = reason }
    }

    // True exactly once, at the first fully attested transition. The host may
    // later choose to publish this edge, never the raw signals or exit code.
    mutating func consume(_ frame: RDPDesktopFrame) -> Bool {
        guard terminal == nil, frame.attempt == id else { return false }
        guard frame.sequence > position else { return false }
        guard frame.sequence == position + 1, frame.sequence <= 4096,
              (frame.signal == .started) == (position == 0) else {
            end(.invalidStream); return false
        }
        position = frame.sequence
        switch frame.signal {
        case .started: break
        case .activated: activated = true
        case .active: active = true
        case .inactive: active = false; activated = false
        case .ready: ready = true
        case .logon, .longLogon, .plainLogon: notified = true
        case .extended, .resized, .metal, .software, .fullscreen, .windowed, .confirmTarget, .reviewCertificate: break
        case .warning:
            // A prompt can put a session back at the login screen.
            if !confirmed { notified = false }
        case .rejected: end(.rejected)
        case .failure: end(.failed)
        case .cancelled: end(.cancelled)
        case .closed: end(.closed)
        case .disconnected: end(.disconnected)
        case .trustFailed: end(.trustFailed)
        }
        guard terminal == nil, !confirmed, notified, activated, active, ready else { return false }
        confirmed = true
        return true
    }
}
#endif
