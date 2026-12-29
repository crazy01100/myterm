import Foundation

@MainActor
enum AutomaticRDPSync {
    static func synchronize(store: RDPProfileStore, settings: SyncSettingsStore,
                            account: CloudAccountStore, vault: VaultSetupStore) async -> SyncAttemptOutcome {
        guard settings.metadataSyncEnabled else { return .disabled }
        guard let uid = account.state.signedInAccount?.uid, let project = account.firebaseProjectID else {
            return .waiting("等待登入恢復")
        }
        let owner = RDPSync.scope(project: project, uid: uid)
        let generation = store.generation
        func validate() throws {
            try Task.checkCancellation()
            guard settings.metadataSyncEnabled, account.state.signedInAccount?.uid == uid,
                  account.firebaseProjectID == project, case .ready = vault.state else { throw CancellationError() }
            try store.validateSync(generation, owner: owner)
        }

        guard case .ready = vault.state else { return .waiting("等待同步保管庫") }
        SyncDiagnosticsJournal.shared.record(.rdp, .started)
        do {
            try validate()
            guard let key = try VaultMasterKeyStore.load(ownerUID: uid, version: VaultCryptoFormat.masterKeyVersion)
            else { throw MetadataSyncPreviewError.missingMasterKey }
            let token = try await account.validIDToken()
            try validate()
            let backend = FirestoreEncryptedCollection(collection: .rdpProfiles, projectID: project)
            let result = try await RDPSync.perform(store: store, project: project, uid: uid, token: token, key: key,
                device: SyncDeviceIdentityStore().loadOrCreate(), backend: backend, validate: validate)
            try validate()
            let outcome = result.outcome
            SyncDiagnosticsJournal.shared.record(.rdp, outcome == .completed ? .completed : .incomplete)
            return outcome
        } catch {
            guard generation == store.generation else { return .cancelled }
            SyncDiagnosticsJournal.shared.record(.rdp, .failed, error: error)
            switch error {
            case is CancellationError: return .cancelled
            case FirestoreBookmarkBackendError.permissionDenied:
                return .failed("同步未獲允許，請確認服務已更新 RDP 規則。本機設定已保留。")
            case FirestoreBookmarkBackendError.documentAlreadyExists:
                return .retryable("其他裝置剛變更主機，稍後重新合併。")
            case let problem as RDPStoreError: return .failed(problem.localizedDescription)
            default: return .failure(error)
            }
        }
    }
}

#if MYTERM_RDP_P4
extension AutomaticRDPSync {
    static func synchronizeLogs(store: RDPProfileStore, settings: SyncSettingsStore,
                                account: CloudAccountStore, vault: VaultSetupStore) async -> SyncAttemptOutcome {
        guard settings.metadataSyncEnabled else { return .disabled }
        guard let uid = account.state.signedInAccount?.uid, let project = account.firebaseProjectID else {
            return .waiting("等待登入恢復")
        }
        let generation = store.generation
        let owner = RDPSync.scope(project: project, uid: uid)
        func check() throws {
            try Task.checkCancellation()
            guard settings.metadataSyncEnabled, account.state.signedInAccount?.uid == uid,
                  account.firebaseProjectID == project, case .ready = vault.state else { throw CancellationError() }
            try store.validateSync(generation, owner: owner)
        }
        guard case .ready = vault.state else { return .waiting("等待同步保管庫") }
        do {
            try check()
            guard let key = try VaultMasterKeyStore.load(ownerUID: uid, version: VaultCryptoFormat.masterKeyVersion)
            else { return .waiting("等待同步保管庫") }
            let token = try await account.validIDToken()
            try check()
            try await RDPLogSync.perform(store: store, project: project, uid: uid, token: token, key: key,
                backend: FirestoreConnectionAuditBackend(projectID: project, collection: .desktop), validate: check)
            return .completed
        } catch {
            guard generation == store.generation, !(error is CancellationError) else { return .cancelled }
            switch error {
            case FirestoreConnectionAuditBackendError.permissionDenied:
                return .failed("請確認 RDP 紀錄同步權限。")
            case RDPStoreError.changed: return .waiting("尚有新紀錄待同步。")
            case RDPStoreError.conflict: return .failed("連線紀錄內容不一致。")
            default: return .failure(error)
            }
        }
    }
}
#endif
