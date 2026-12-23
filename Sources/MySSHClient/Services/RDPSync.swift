import Foundation

enum RDPSync {
    enum Result { case completed, pending, conflicts }

    private struct Payload: Codable {
        let schema: Int
        let profile: RDPProfile
    }

    static func scope(project: String, uid: String) -> String {
        BookmarkSyncPolicy.scope(project: project, uid: uid)
    }

    static func seal(_ value: RDPRemoteValue, owner: String, key: VaultMasterKey,
                     device: UUID) throws -> EncryptedSyncRecord {
        guard value.revision > 0, value.revision < UInt64(Int64.max) else { throw RDPStoreError.invalid }
        var data = Data()
        if let profile = value.value {
            guard value.id == profile.id, try profile.validated() == profile else { throw RDPStoreError.invalid }
            data = try JSONEncoder().encode(Payload(schema: 1, profile: profile))
        }
        guard data.count <= FirestoreEncryptedCollection.maximumCiphertextSize else { throw RDPStoreError.capacity }
        return try VaultRecordCrypto.encrypt(data, context: VaultRecordContext(
            ownerUID: owner, recordID: value.id, recordType: .rdpProfile,
            keyVersion: key.version, formatVersion: VaultCryptoFormat.recordVersion,
            revision: value.revision, modifiedAt: Date(timeIntervalSince1970: floor(Date().timeIntervalSince1970)),
            modifiedByDeviceID: device, deleted: value.value == nil), masterKey: key)
    }

    static func decode(_ record: EncryptedSyncRecord, owner: String, key: VaultMasterKey) throws -> RDPRemoteValue {
        guard record.recordType == .rdpProfile, record.keyVersion == key.version,
              record.formatVersion == VaultCryptoFormat.recordVersion,
              record.revision > 0, record.revision < UInt64(Int64.max),
              record.ciphertext.count <= FirestoreEncryptedCollection.maximumCiphertextSize,
              record.ciphertext.isEmpty == record.deleted else { throw RDPStoreError.invalid }
        let data = try VaultRecordCrypto.decrypt(record, ownerUID: owner, masterKey: key)
        if record.deleted {
            guard data.isEmpty else { throw RDPStoreError.invalid }
            return .init(id: record.id, value: nil, revision: record.revision)
        }
        let decoded = try JSONDecoder().decode(Payload.self, from: data)
        guard decoded.schema == 1, decoded.profile.id == record.id,
              try decoded.profile.validated() == decoded.profile else { throw RDPStoreError.invalid }
        return .init(id: record.id, value: decoded.profile, revision: record.revision)
    }

    @MainActor
    static func perform(store: RDPProfileStore, project: String, uid: String, token: String,
                        key: VaultMasterKey, device: UUID, backend: any EncryptedCollectionBackend,
                        validate: () throws -> Void) async throws -> Result {
        let owner = scope(project: project, uid: uid), generation = store.generation
        func check() throws {
            try Task.checkCancellation()
            try validate()
            try store.validateSync(generation, owner: owner)
        }
        try check()
        let documents = try await backend.fetch(ownerUID: uid, idToken: token)
        try check()
        // Decode the complete snapshot before any mutation. Missing, corrupt and
        // duplicate records fail the pass without discarding offline edits.
        let incoming = try documents.map { try decode($0.record, owner: owner, key: key) }
        try store.merge(incoming, generation: generation, owner: owner)
        let tokens = Dictionary(uniqueKeysWithValues: documents.map { ($0.record.id, $0.updateTime) })
        let pending = store.partition.entries.filter { !$0.conflict && $0.pending }
        for original in pending {
            try check()
            guard let latest = store.partition.entries.first(where: { $0.id == original.id }),
                  latest.pending, !latest.conflict, latest.revision == original.revision else { continue }
            let sent = RDPRemoteValue(id: latest.id, value: latest.value, revision: latest.revision + 1)
            let record = try seal(sent, owner: owner, key: key, device: device)
            try await backend.write(record, expectedUpdateTime: tokens[record.id], ownerUID: uid, idToken: token)
            try check()
            try store.acknowledge(sent, generation: generation, owner: owner)
        }
        if !store.conflicts.isEmpty { return .conflicts }
        if store.partition.entries.contains(where: \.pending) { return .pending }
        return .completed
    }
}
