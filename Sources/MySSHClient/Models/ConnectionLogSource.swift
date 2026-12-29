import Foundation
import IOKit

/// A snapshot of the initiating Mac. Never infer the device from a user-editable name.
struct ConnectionLogSource: Codable, Equatable, Sendable {
    enum Kind: String, Codable, Sendable {
        case notebook, desktop, iMac, unknown

        init(product: String) {
            switch product {
            case let p where p.hasPrefix("MacBook"): self = .notebook
            case let p where p.hasPrefix("iMac"): self = .iMac
            case let p where ["Mac mini", "Mac Studio", "Mac Pro"].contains(where: p.hasPrefix): self = .desktop
            default: self = .unknown
            }
        }

        var symbol: String {
            switch self {
            case .notebook: "laptopcomputer"
            case .desktop: "macmini"
            case .iMac: "desktopcomputer"
            case .unknown: "display"
            }
        }
    }

    let id: UUID
    let name: String
    let kind: Kind

    static func snapshot(id: UUID, name: String? = nil) -> Self {
        let proposed = name?.trimmingCharacters(in: .whitespacesAndNewlines)
        let label = proposed?.isEmpty == false ? proposed! : ProcessInfo.processInfo.hostName
        let safe = String(label.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) })
        var bounded = ""
        for character in safe.prefix(128) {
            guard bounded.utf8.count + character.utf8.count <= 384 else { break }
            bounded.append(character)
        }
        return .init(id: id, name: bounded.isEmpty ? "Mac" : bounded, kind: localKind)
    }

    private static let localKind: Kind = {
        let node = IORegistryEntryFromPath(kIOMainPortDefault, "IODeviceTree:/product")
        guard node != 0 else { return .unknown }
        defer { IOObjectRelease(node) }
        guard let raw = IORegistryEntryCreateCFProperty(node, "product-name" as CFString,
                kCFAllocatorDefault, 0)?.takeRetainedValue() else { return .unknown }
        if let data = raw as? Data {
            return Kind(product: String(decoding: data.prefix(while: { $0 != 0 }), as: UTF8.self))
        }
        return Kind(product: raw as? String ?? "")
    }()
}
