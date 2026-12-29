#if MYTERM_RDP_P4
import Foundation

protocol RDPLogBackend: Sendable {
    func fetchSnapshot(ownerUID: String, idToken: String) async throws -> FirestoreConnectionAuditSnapshot
    func create(_ record: EncryptedSyncRecord, ownerUID: String, idToken: String) async throws -> EncryptedSyncRecord
    func existing(_ id: UUID, ownerUID: String, idToken: String) async throws -> EncryptedSyncRecord
    func delete(recordID: UUID, ownerUID: String, idToken: String) async throws
}
extension FirestoreConnectionAuditBackend: RDPLogBackend {}

enum RDPLogSync {
    static func seal(_ row: RDPDesktopRecord, owner: String, key: VaultMasterKey) throws -> EncryptedSyncRecord {
        guard row.valid, !row.state.ongoing else { throw RDPStoreError.invalid }
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        let context = ConnectionAuditSyncCodec.context(type: .rdpConnectionAudit, recordID: row.id,
                                                       ownerUID: owner, masterKey: key)
        return try VaultRecordCrypto.encrypt(encoder.encode(row), context: context, masterKey: key)
    }

    static func open(_ value: EncryptedSyncRecord, owner: String, key: VaultMasterKey) throws -> RDPDesktopRecord {
        guard value.recordType == .rdpConnectionAudit, value.revision == 1, !value.deleted,
              value.modifiedAt == Date(timeIntervalSince1970: 0),
              value.modifiedByDeviceID == UUID(uuidString: "00000000-0000-0000-0000-000000000000"),
              value.keyVersion == key.version, value.formatVersion == VaultCryptoFormat.recordVersion,
              value.ciphertext.count <= FirestoreConnectionAuditBackend.maximumCiphertextSize
        else { throw RDPStoreError.invalid }
        let data = try VaultRecordCrypto.decrypt(value, ownerUID: owner, masterKey: key)
        let record = try JSONDecoder().decode(RDPDesktopRecord.self, from: data)
        guard record.id == value.id, record.valid, !record.state.ongoing else { throw RDPStoreError.invalid }
        return record
    }

    @MainActor
    static func perform(store: RDPProfileStore, project: String, uid: String, token: String,
                        key: VaultMasterKey, backend: any RDPLogBackend,
                        validate: () throws -> Void) async throws {
        let owner = RDPSync.scope(project: project, uid: uid)
        let generation = store.generation
        let history = store.desktopHistory
        func check() throws {
            try Task.checkCancellation()
            try validate()
            try store.validateSync(generation, owner: owner)
            try history.requireScope(owner)
        }

        try check()
        let snapshot = try await backend.fetchSnapshot(ownerUID: uid, idToken: token)
        try check()
        guard let now = snapshot.serverDate, now.timeIntervalSinceReferenceDate.isFinite else {
            throw FirestoreConnectionAuditBackendError.invalidResponse
        }
        let cutoff = now.addingTimeInterval(-RDPDesktopIndex.retention)
        let local = history.index.records
        let revision = history.localFinals
        let byID = Dictionary(uniqueKeysWithValues: local.map { ($0.id, $0) })
        var seen = Set<UUID>()
        var incoming: [RDPDesktopRecord] = []
        var expired: [UUID] = []
        // Validate every page, including expired rows, before changing either side.
        for document in snapshot.records {
            let row = try open(document, owner: owner, key: key)
            guard seen.insert(row.id).inserted, byID[row.id].map({ $0 == row }) ?? true
            else { throw RDPStoreError.conflict }
            if row.retentionDate < cutoff { expired.append(row.id) }
            else { incoming.append(row) }
        }

        // Finish pending uploads before applying the local 1,000 row cap to the union.
        for row in local where !row.state.ongoing && row.retentionDate >= cutoff && !seen.contains(row.id) {
            try check()
            let sealed = try seal(row, owner: owner, key: key)
            do {
                let created = try await backend.create(sealed, ownerUID: uid, idToken: token)
                guard created == sealed else { throw RDPStoreError.invalid }
            } catch FirestoreConnectionAuditBackendError.documentAlreadyExists {
                try check()
                let raced = try await backend.existing(row.id, ownerUID: uid, idToken: token)
                guard try open(raced, owner: owner, key: key) == row else { throw RDPStoreError.conflict }
            }
        }
        try check()
        guard revision == history.localFinals else { throw RDPStoreError.changed }
        try await history.mergeForSync(incoming, partition: store.partition, owner: owner, reference: now)
        for id in expired {
            try check()
            try await backend.delete(recordID: id, ownerUID: uid, idToken: token)
        }
        try check()
        guard revision == history.localFinals else { throw RDPStoreError.changed }
    }
}
#endif
