import CryptoKit
import Foundation
import Security

enum CloudSessionLegacyImportPolicy: Equatable {
    case productionCompatible
    case isolatedChannel

    var allowsProductionLegacyItem: Bool {
        self == .productionCompatible
    }

    static func resolve(
        developmentMode: Bool,
        updateLabMode: Bool
    ) -> CloudSessionLegacyImportPolicy {
        developmentMode || updateLabMode ? .isolatedChannel : .productionCompatible
    }

    static func current(bundle: Bundle = .main) -> CloudSessionLegacyImportPolicy {
        resolve(
            developmentMode: bundle.object(
                forInfoDictionaryKey: "MyTermDevelopmentMode"
            ) as? Bool == true,
            updateLabMode: bundle.object(
                forInfoDictionaryKey: "MyTermUpdateLabMode"
            ) as? Bool == true
        )
    }
}

enum CloudSessionKeychainStore {
    private static let service = "tw.local.MySSHClient.firebase-session"
    private static let isolatedChannelResetKey = "cloudSession.isolatedChannelReset.v1"

    @discardableResult
    static func resetIsolatedChannelSessionIfNeeded(
        projectID: String,
        legacyImportPolicy: CloudSessionLegacyImportPolicy = .current(),
        defaults: UserDefaults = .standard
    ) throws -> Bool {
        guard legacyImportPolicy == .isolatedChannel,
              !defaults.bool(forKey: isolatedChannelResetKey) else {
            return false
        }
        _ = try deleteRefreshToken(projectID: projectID, defaults: defaults)
        defaults.set(true, forKey: isolatedChannelResetKey)
        return true
    }

    // A local-only hint inside the authenticated vault. A token written by an
    // older build or an interrupted rotation cannot select a different owner.
    private static let bindingService = "tw.local.MySSHClient.rdp-offline.v1"
    private struct Binding: Codable {
        let scope: String
        let tokenDigest: Data
    }

    private static func blockedKey(_ projectID: String) -> String {
        "cloudSession.rdpOfflineBlocked.v1." + projectID
    }

    static func offlineRDPScope(projectID: String, legacyImportPolicy: CloudSessionLegacyImportPolicy,
                                defaults: UserDefaults = .standard) -> String? {
        // Never import legacy credentials or bypass the isolated-channel reset at startup.
        guard legacyImportPolicy.allowsProductionLegacyItem || defaults.bool(forKey: isolatedChannelResetKey),
              !defaults.bool(forKey: blockedKey(projectID)),
              var pair = try? LocalSecretVaultStore.existingPair(
                service: service, companionService: bindingService, account: projectID) else { return nil }
        defer { pair.0.resetBytes(in: pair.0.indices) }
        guard !pair.0.isEmpty,
              let binding = try? JSONDecoder().decode(Binding.self, from: pair.1),
              binding.scope.utf8.count == 64, binding.scope.allSatisfy({ $0.isHexDigit }),
              Data(SHA256.hash(data: pair.0)) == binding.tokenDigest else { return nil }
        return binding.scope
    }

    static func invalidateOfflineRDP(projectID: String, defaults: UserDefaults = .standard) {
        // Defaults can only veto access. A failed vault write must fail closed on relaunch.
        defaults.set(true, forKey: blockedKey(projectID))
        _ = try? LocalSecretVaultStore.delete(service: bindingService, account: projectID)
    }

    static func saveRefreshToken(_ token: String, projectID: String, rdpScope: String? = nil,
                                 defaults: UserDefaults = .standard) throws {
        var bytes = Data(token.utf8)
        defer { bytes.resetBytes(in: bytes.indices) }
        guard !bytes.isEmpty else { throw KeychainStoreError.invalidData }
        guard let rdpScope else {
            invalidateOfflineRDP(projectID: projectID, defaults: defaults)
            try LocalSecretVaultStore.save(bytes, service: service, account: projectID)
            return
        }
        guard rdpScope.utf8.count == 64, rdpScope.allSatisfy({ $0.isHexDigit }) else {
            throw KeychainStoreError.invalidData
        }
        let binding = Binding(scope: rdpScope, tokenDigest: Data(SHA256.hash(data: bytes)))
        try LocalSecretVaultStore.save(bytes, service: service, account: projectID,
                                      companion: (bindingService, try JSONEncoder().encode(binding)))
        defaults.removeObject(forKey: blockedKey(projectID))
    }

    static func refreshToken(
        projectID: String,
        legacyImportPolicy: CloudSessionLegacyImportPolicy = .current()
    ) throws -> String? {
        if let data = try LocalSecretVaultStore.data(service: service, account: projectID) {
            guard let token = String(data: data, encoding: .utf8) else {
                throw KeychainStoreError.invalidData
            }
            return token
        }
        guard legacyImportPolicy.allowsProductionLegacyItem else { return nil }
        guard try LocalSecretVaultStore.shouldImportLegacy(
            service: service,
            account: projectID
        ) else { return nil }

        guard var data = try legacyRefreshTokenData(projectID: projectID) else { return nil }
        defer { data.resetBytes(in: data.indices) }
        try LocalSecretVaultStore.save(data, service: service, account: projectID)
        guard let token = String(data: data, encoding: .utf8) else {
            throw KeychainStoreError.invalidData
        }
        return token
    }

    private static func legacyRefreshTokenData(projectID: String) throws -> Data? {
        var query = baseQuery(projectID: projectID)
        query[kSecReturnData] = true
        query[kSecMatchLimit] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw KeychainStoreError.operationFailed(status) }
        guard let data = item as? Data else { throw KeychainStoreError.invalidData }
        return data
    }

    @discardableResult
    static func deleteRefreshToken(projectID: String, defaults: UserDefaults = .standard) throws -> KeychainDeletionResult {
        invalidateOfflineRDP(projectID: projectID, defaults: defaults)
        let removedFromVault = try LocalSecretVaultStore.delete(
            service: service,
            account: projectID
        )
        return removedFromVault ? .removed : .notFound
    }

    private static func baseQuery(projectID: String) -> [CFString: Any] {
        [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: projectID
        ]
    }
}
