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
            let outcome: SyncAttemptOutcome
            switch result {
            case .completed:
                outcome = store.unbound.isEmpty ? .completed : .waiting("本機設定尚未移入帳號，請到主機頁確認。")
            case .conflicts: outcome = .waiting(RDPStoreError.conflict.localizedDescription)
            case .pending: outcome = .waiting("尚有變更等待下次同步。")
            }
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
