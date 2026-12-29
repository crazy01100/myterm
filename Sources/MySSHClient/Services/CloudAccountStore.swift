import AppKit
import Combine
import Foundation

enum CloudAccountState: Equatable {
    case unavailable(String)
    case signedOut
    case restoring
    case signingIn
    case signedIn(FirebaseAccount)
    case failed(String)

    var signedInAccount: FirebaseAccount? {
        guard case .signedIn(let account) = self else { return nil }
        return account
    }
}

enum CloudAccountStoreError: LocalizedError {
    case notSignedIn

    var errorDescription: String? {
        "尚未登入 Google 帳號。"
    }
}

@MainActor
final class CloudAccountStore: ObservableObject {
    @Published private(set) var state: CloudAccountState
    // This selects local desktop data only. It never populates signedInAccount.
    @Published private(set) var offlineRDPScope: String?
    @Published private(set) var canRetryGoogleSignIn = false
    let cloudSyncServiceNotice: String?

    private let client: GoogleFirebaseAuthClient?
    private let configuration: CloudConfiguration?
    private let legacySessionImportPolicy: CloudSessionLegacyImportPolicy
    private var currentIDToken: String?
    private var currentTokenExpiresAt: Date?
    private var signInTask: Task<Void, Never>?
    private var tokenRefreshTask: Task<String, Error>?
    private(set) var credentialGeneration = 0
    private enum RestoreDisposition { case initial, retryableFailure, blocked, restored }
    private var restoreDisposition: RestoreDisposition = .initial
    private var restorationTask: Task<Void, Never>?
    private var pendingGoogleSignIn: GoogleSignInRetryCredential?
    private var retryExpiryTask: Task<Void, Never>?
    private let openAuthorizationURL: (URL) -> Bool

    var canRetrySessionRestore: Bool { restoreDisposition == .retryableFailure }

    init(bundle: Bundle = .main, openAuthorizationURL: @escaping (URL) -> Bool = { NSWorkspace.shared.open($0) }) {
        self.openAuthorizationURL = openAuthorizationURL
        legacySessionImportPolicy = .current(bundle: bundle)
        let notice = (bundle.object(forInfoDictionaryKey: "MyTermCloudSyncServiceNotice") as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        cloudSyncServiceNotice = notice.flatMap { $0.isEmpty ? nil : $0 }
        do {
            let configuration = try CloudConfiguration.load(bundle: bundle)
            self.configuration = configuration
            client = GoogleFirebaseAuthClient(configuration: configuration)
            state = .signedOut
            offlineRDPScope = CloudSessionKeychainStore.offlineRDPScope(
                projectID: configuration.firebaseProjectID, legacyImportPolicy: legacySessionImportPolicy)
        } catch {
            configuration = nil
            client = nil
            state = .unavailable(error.localizedDescription)
        }
    }

    func restoreIfPossible(retryTransientFailure: Bool = false) async {
        if let restorationTask {
            await restorationTask.value
            return
        }
        guard restoreDisposition == .initial || (retryTransientFailure && canRetrySessionRestore) else { return }
        guard let client, let configuration else { return }
        let generation = credentialGeneration
        restoreDisposition = .blocked
        let task = Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                try CloudSessionKeychainStore.resetIsolatedChannelSessionIfNeeded(
                    projectID: configuration.firebaseProjectID,
                    legacyImportPolicy: legacySessionImportPolicy
                )
                guard let refreshToken = try CloudSessionKeychainStore.refreshToken(
                    projectID: configuration.firebaseProjectID,
                    legacyImportPolicy: legacySessionImportPolicy
                ) else {
                    forgetOfflineDesktop()
                    state = .signedOut
                    return
                }
                if let prior = offlineRDPScope,
                   CloudSessionKeychainStore.offlineRDPScope(projectID: configuration.firebaseProjectID,
                       legacyImportPolicy: legacySessionImportPolicy) != prior {
                    forgetOfflineDesktop()
                }
                state = .restoring
                let session = try await client.refresh(refreshToken: refreshToken)
                guard generation == credentialGeneration, !Task.isCancelled else { return }
                if let prior = offlineRDPScope,
                   RDPSync.scope(project: configuration.firebaseProjectID, uid: session.account.uid) != prior {
                    throw CloudAccountStoreError.notSignedIn
                }
                try persist(session)
                restoreDisposition = .restored
            } catch {
                guard generation == credentialGeneration else { return }
                restoreDisposition = Self.isTransientRestoreError(error) ? .retryableFailure : .blocked
                if !canRetrySessionRestore { forgetOfflineDesktop() }
                state = .failed(canRetrySessionRestore
                    ? "暫時無法恢復 Google 登入，將於下一次同步時再試。"
                    : "無法恢復 Google 登入，請檢查帳號或重新登入。")
            }
        }
        restorationTask = task
        await task.value
        if generation == credentialGeneration { restorationTask = nil }
    }

    private static func isTransientRestoreError(_ error: Error) -> Bool {
        if let error = error as? URLError {
            return [.notConnectedToInternet, .timedOut, .networkConnectionLost, .cannotConnectToHost,
                    .cannotFindHost, .dnsLookupFailed, .resourceUnavailable].contains(error.code)
        }
        if case GoogleFirebaseAuthError.firebaseRefreshFailed(let status) = error {
            return status == 429 || (500...599).contains(status)
        }
        return false
    }

    private func forgetOfflineDesktop() {
        guard let project = firebaseProjectID, offlineRDPScope != nil else { return }
        offlineRDPScope = nil
        CloudSessionKeychainStore.invalidateOfflineRDP(projectID: project)
    }

    private func stopSessionRestoration() {
        restoreDisposition = .blocked
        restorationTask?.cancel()
        restorationTask = nil
    }

    func signIn() {
        beginSignIn(retry: nil)
    }

    func retrySignIn() {
        guard signInTask == nil else { return }
        let retry = pendingGoogleSignIn.flatMap { $0.remainingLifetime() > 0 ? $0 : nil }
        beginSignIn(retry: retry)
    }

    func signInWithDifferentAccount() {
        cancelSignIn()
        beginSignIn(retry: nil, selectAccount: true)
    }

    private func clearGoogleSignInRetry() {
        retryExpiryTask?.cancel()
        retryExpiryTask = nil
        pendingGoogleSignIn = nil
        canRetryGoogleSignIn = false
    }

    private func retainGoogleSignInRetry(_ credential: GoogleSignInRetryCredential) {
        clearGoogleSignInRetry()
        let remaining = credential.remainingLifetime()
        guard remaining > 0 else { return }
        pendingGoogleSignIn = credential
        canRetryGoogleSignIn = true
        let id = credential.id
        // The expiry task captures only the ID, never another copy of the token.
        retryExpiryTask = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(remaining)) } catch { return }
            guard let self, self.pendingGoogleSignIn?.id == id else { return }
            self.clearGoogleSignInRetry()
        }
    }

    private func beginSignIn(retry: GoogleSignInRetryCredential?, selectAccount: Bool = false) {
        guard signInTask == nil, let client, configuration != nil else { return }
        forgetOfflineDesktop()
        clearGoogleSignInRetry()
        credentialGeneration += 1
        stopSessionRestoration()
        tokenRefreshTask?.cancel()
        tokenRefreshTask = nil
        let generation = credentialGeneration
        state = .signingIn
        signInTask = Task { [weak self] in
            guard let self else { return }
            defer { if generation == self.credentialGeneration { self.signInTask = nil } }
            var credential = retry
            do {
                if credential == nil {
                    let pkce = try OAuthPKCE.generate()
                    let stateValue = try OAuthSecureRandom.base64URL(byteCount: 32)
                    let nonce = try OAuthSecureRandom.base64URL(byteCount: 32)
                    let listener = try await LoopbackOAuthListener.start(expectedState: stateValue)
                    guard let redirectURI = listener.redirectURI else {
                        listener.cancel()
                        throw GoogleFirebaseAuthError.invalidRedirectURI
                    }
                    let authorizationURL = try client.authorizationURL(
                        redirectURI: redirectURI,
                        pkce: pkce,
                        state: stateValue,
                        nonce: nonce,
                        selectAccount: selectAccount
                    )
                    guard self.openAuthorizationURL(authorizationURL) else {
                        listener.cancel()
                        throw GoogleFirebaseAuthError.invalidAuthorizationURL
                    }
                    let callback = try await listener.waitForCallback()
                    credential = try await client.prepareSignIn(
                        authorizationCode: callback.code,
                        redirectURI: redirectURI,
                        pkceVerifier: pkce.verifier,
                        nonce: nonce
                    )
                }
                try Task.checkCancellation()
                guard generation == self.credentialGeneration, let credential else { return }
                let session = try await client.completeSignIn(credential)
                guard !Task.isCancelled, generation == self.credentialGeneration else { return }
                try persist(session)
            } catch is CancellationError {
                guard generation == self.credentialGeneration else { return }
                self.state = .signedOut
            } catch {
                guard generation == self.credentialGeneration, !Task.isCancelled else { return }
                if case GoogleFirebaseAuthError.cloudSyncAccessUnavailable = error, let credential {
                    self.retainGoogleSignInRetry(credential)
                }
                self.state = .failed(error.localizedDescription)
            }
        }
    }

    func cancelSignIn() {
        forgetOfflineDesktop()
        clearGoogleSignInRetry()
        credentialGeneration += 1
        stopSessionRestoration()
        tokenRefreshTask?.cancel()
        tokenRefreshTask = nil
        signInTask?.cancel()
        signInTask = nil
        state = .signedOut
    }

    func signOut() {
        offlineRDPScope = nil
        clearGoogleSignInRetry()
        credentialGeneration += 1
        stopSessionRestoration()
        tokenRefreshTask?.cancel()
        tokenRefreshTask = nil
        signInTask?.cancel()
        signInTask = nil
        currentIDToken = nil
        currentTokenExpiresAt = nil
        guard let configuration else { return }
        do {
            let result = try CloudSessionKeychainStore.deleteRefreshToken(
                projectID: configuration.firebaseProjectID
            )
            if case .manualCleanupRequired(let status) = result {
                throw KeychainStoreError.operationFailed(status)
            }
            state = .signedOut
        } catch {
            state = .failed("無法清除這台 Mac 的登入狀態：\(error.localizedDescription)")
        }
    }

    func validIDToken() async throws -> String {
        guard case .signedIn(let account) = state,
              let client,
              let configuration else {
            throw CloudAccountStoreError.notSignedIn
        }
        if let currentIDToken,
           let currentTokenExpiresAt,
           currentTokenExpiresAt.timeIntervalSinceNow > 90 {
            return currentIDToken
        }
        if let tokenRefreshTask { return try await tokenRefreshTask.value }
        guard let refreshToken = try CloudSessionKeychainStore.refreshToken(
            projectID: configuration.firebaseProjectID,
            legacyImportPolicy: legacySessionImportPolicy
        ) else {
            invalidateRejectedSession()
            throw CloudAccountStoreError.notSignedIn
        }
        let generation = credentialGeneration
        let task = Task { @MainActor in
            let session: FirebaseSession
            do {
                session = try await client.refresh(refreshToken: refreshToken)
            } catch {
                if self.credentialGeneration == generation, !Task.isCancelled,
                   !Self.isTransientRestoreError(error) {
                    self.invalidateRejectedSession()
                }
                throw error
            }
            try Task.checkCancellation()
            guard self.credentialGeneration == generation,
                  self.state.signedInAccount?.uid == account.uid else { throw CancellationError() }
            guard session.account.uid == account.uid else {
                self.invalidateRejectedSession()
                throw CloudAccountStoreError.notSignedIn
            }
            try self.persist(session)
            return session.idToken
        }
        tokenRefreshTask = task
        defer { if credentialGeneration == generation { tokenRefreshTask = nil } }
        return try await task.value
    }

    private func invalidateRejectedSession() {
        forgetOfflineDesktop()
        stopSessionRestoration()
        currentIDToken = nil
        currentTokenExpiresAt = nil
        state = .failed("無法恢復 Google 登入，請檢查帳號或重新登入。")
    }

    var firebaseProjectID: String? { configuration?.firebaseProjectID }

    private func persist(_ session: FirebaseSession) throws {
        guard let configuration else { return }
        guard !session.account.uid.isEmpty else { throw CloudAccountStoreError.notSignedIn }
        let owner = RDPSync.scope(project: configuration.firebaseProjectID, uid: session.account.uid)
        try CloudSessionKeychainStore.saveRefreshToken(
            session.refreshToken,
            projectID: configuration.firebaseProjectID,
            rdpScope: owner
        )
        offlineRDPScope = owner
        currentIDToken = session.idToken
        currentTokenExpiresAt = session.expiresAt
        state = .signedIn(session.account)
    }
}
