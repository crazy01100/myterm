# MyTerm Firebase and Google Sign-In Setup

[繁體中文](FIREBASE_SETUP.md) | **English**

This guide is for developers building MyTerm from source who want to enable Google sign-in and cross-device sync.

## Check whether you need this setup

| How you use MyTerm | Do you need your own Firebase project? |
|---|---|
| Install the official MyTerm release | Not for local features. Developer-hosted sync is closed to new users; existing users retain access. |
| Build from source for hosts, SSH, Terminal, Serial, and SFTP only | No. Without cloud configuration, the build supports local features. |
| Build from source with Google sign-in and cross-device sync | Yes. Follow this guide using your own Firebase/Google Cloud project. |

Accounts, UIDs, Firestore data, and encrypted sync records are separate across Firebase projects. Independently built apps should not use MyTerm's official Firebase project.

## Service availability and sign-in messages

The developer-hosted service uses a free plan with limited capacity and is closed to new users. MyTerm retains sync support. Self-hosted builds use your own Firebase project and access policy without connecting to the developer's service. Existing encrypted data and accounts do not automatically move between projects; changing the Project ID is not a data migration.

If the app says that this cloud sync service is unavailable to your Google account, existing users should check that they chose their original Google account; new users should follow this guide to set up their own service and build. This does not require a separate MyTerm account. Network failures, quota errors, and Google credential problems are not indiscriminately classified as this access restriction.

For your own service, Firebase Authentication → Settings → User actions → Enable create can be disabled to prevent new accounts from joining. Keep the Google provider enabled for existing users. This does not cap existing users' usage or replace Firestore Security Rules. Verify existing sign-in, session recovery after restarting, sync, and rejection of new accounts. Do not disable the Google provider or enforce an incompatible App Check configuration as a shortcut.

Cloud-configured builds outside Update Lab embed the optional `Config/Local/CloudSyncServiceNotice.txt` as `MyTermCloudSyncServiceNotice`. Self-hosters can omit the file. Never put credentials or private data in it. Account & Sync omits this text and still reports sign-in errors when Firebase denies access.

## Architecture and security boundaries

MyTerm's cloud flow has two layers:

1. Google Desktop OAuth obtains a Google ID token, which Firebase Authentication exchanges for a Firebase UID and ID token.
2. Only after the user enables sync does MyTerm use the Firebase ID token to access Cloud Firestore. Hosts, groups, passwords, and finalized Logs are end-to-end encrypted on the Mac first. Firestore stores ciphertext and necessary version information.

The actual access boundaries are Firebase Authentication, the project's [Firestore Security Rules](firestore.rules), and MyTerm's end-to-end encryption. The OAuth Client ID, Desktop Client Secret, and Firebase Web API Key ship with the desktop app and cannot be treated as server-side secrets. Even so, this project prohibits committing real configuration files to Git to prevent misuse of project identifiers and operational data.

## Requirements

- A Firebase/Google Cloud project you can administer.
- Use [the project’s pinned Node.js 24.24.0](Config/Security/node-tools.json). On the Node 24 line, the Firebase SDK requires at least 24.12.0, while node-gyp and re2 in the tool lockfile require at least 24.15.0.

- On an Apple Silicon development Mac, Firestore Emulator 1.23.0 requires Java 25. Follow the [development guide](DEVELOPMENT.en.md#isolated-base-and-java-on-apple-silicon) to prepare the isolated Temurin 25 runtime. System Java stays unchanged. App users do not need Java.
- Install and prepare the pinned Firebase CLI as shown in section 7, then use `scripts/firebase-tools.sh` to run it.
- Development tools also require Python 3.12 or later. Before launch, the wrapper verifies the lockfile, Rules test peer requirements and both minimatch imports. Run `./scripts/project-node.sh --npm run test:development-tools` to test the actual consumers.
- macOS 27, Apple Silicon, and Xcode 27 or compatible Command Line Tools to build MyTerm.

The Firebase wrapper supports only this guide's Firestore deployment, basic account setup and local `demo-myterm` emulators. Auth import, Hosting, alternate configurations and arbitrary test subprocess commands are rejected. See [Security maintenance](SECURITY_MAINTENANCE.en.md) for dependency exceptions, expiry and limitations.

Firestore Emulator Rules paths, project directories, and symlink targets must not contain `{`/`}`. The project wrapper rejects them before startup as a retained input guard (the original braces advisory was withdrawn). Use a path without braces if rejected; do not bypass the wrapper. Normal automatic Rules reloads remain available. See [Security maintenance](SECURITY_MAINTENANCE.en.md).

## 1. Create a Firebase project

1. Create a project in the Firebase Console, or add Firebase to a Google Cloud project you administer.
2. Record its Firebase Project ID. The Firebase, OAuth, and local configuration used below must all refer to that same project.
3. Do not use the literal `YOUR_FIREBASE_PROJECT_ID` placeholder as a real value.

A Project ID is not a password, but it determines the deployment and data-access target. Specify it explicitly for every deployment; MyTerm supplies no default production project.

Reference: [Firebase project and Apple app setup](https://firebase.google.com/docs/ios/setup)

## 2. Enable Firebase Authentication

1. Open Authentication in the Firebase Console.
2. Under Sign-in method, enable the Google provider.
3. Set the project's support email address.

MyTerm calls the Firebase Identity Toolkit and Secure Token APIs to exchange the Google ID token for a Firebase session and refresh it. If the Google provider is disabled, Firebase sign-in will fail even if Google OAuth succeeds.

Reference: [Enable Google sign-in for Firebase Authentication](https://firebase.google.com/docs/auth/web/google-signin)

## 3. Create Cloud Firestore

1. Create the Cloud Firestore `(default)` database in the Firebase Console.
2. Choose a region appropriate for your users and regulatory requirements. Its location generally cannot be changed directly after creation.
3. The initial rules mode is not MyTerm's final access policy. Deploy the repository's `firestore.rules` and `firestore.indexes.json` before production use.

MyTerm uses these data paths:

```text
users/<Firebase UID>/vaultKeys/current
users/<Firebase UID>/vault/<record UUID>
users/<Firebase UID>/connectionLogs/<record UUID>
users/<Firebase UID>/rdpConnectionLogs/<record UUID>
```

The repository's rules allow signed-in users to access only their own UID paths and constrain document fields, size, revisions, and ciphertext format. `connectionLogs` contains encrypted final records that cannot be updated after creation. Deletion is used by the app's fixed 30-day retention cleanup; the Logs interface offers no manual deletion. Do not replace these rules with unrestricted test rules.

Reference: [Create and manage Cloud Firestore databases](https://firebase.google.com/docs/firestore/manage-databases)

## 4. Register the app and obtain Firebase configuration

1. Add an Apple app in the Firebase project settings.
2. Match its Bundle ID to `CFBundleIdentifier` in [Resources/Info.plist](Resources/Info.plist). The original project defaults to `tw.local.MySSHClient`. If a fork changes the Bundle ID, update both the Firebase app and the plist.
3. Download `GoogleService-Info.plist`.
4. Save it at:

```text
Config/Local/GoogleService-Info.plist
```

`scripts/configure-cloud.sh` reads only the Firebase API Key and Project ID from this file. At runtime, MyTerm uses the generated `MyTermCloudConfig.plist`; a normal build does not need to bundle the original `GoogleService-Info.plist`.

## 5. Create a Google Desktop OAuth client

1. Configure the OAuth consent screen/Google Auth Platform branding and audience in the same Google Cloud project.
2. If the application is in Testing, add the accounts you will use to its test users.
3. Create an OAuth client with the Desktop app application type. Do not create a Web application client.
4. Download the OAuth client JSON and save it at:

```text
Config/Local/GoogleOAuthClient.json
```

A desktop client does not need a fixed redirect URI registered in the Console. Each sign-in starts a temporary callback on a random port at `127.0.0.1`, using the `openid email profile` scopes, PKCE, state, and nonce.

Reference: [Google OAuth 2.0 for Desktop Apps](https://developers.google.com/identity/protocols/oauth2/native-app)

## 6. Generate MyTerm cloud configuration

Confirm that both input files exist:

```text
Config/Local/GoogleService-Info.plist
Config/Local/GoogleOAuthClient.json
```

Then run:

```sh
chmod 600 Config/Local/GoogleService-Info.plist Config/Local/GoogleOAuthClient.json
./scripts/configure-cloud.sh
```

The script validates the OAuth JSON format and matching Project IDs, then generates:

```text
Config/Local/MyTermCloudConfig.plist
```

All three real configuration files belong in Git-ignored `Config/Local/`. Do not commit them, upload them to issues, attach them to releases, or paste them into chats. These commands check formats and required keys; avoid recording, screenshotting, or sharing real values:

```sh
plutil -lint Config/Local/GoogleService-Info.plist
plutil -lint Config/Local/MyTermCloudConfig.plist
jq -e '.installed.client_id and .installed.client_secret and .installed.project_id' \
  Config/Local/GoogleOAuthClient.json
```

## 7. Test and deploy Firestore Rules

Install the pinned Firebase tools, verify the upstream files without modifying them, and run the local emulator tests first.

```sh
./scripts/project-node.sh --npm ci --ignore-scripts
./scripts/project-node.sh scripts/verify-firebase-tools.cjs --apply-minimatch
./scripts/project-node.sh --npm run test:firestore-rules
```

Sign in to the Firebase CLI:

```sh
./scripts/firebase-tools.sh login
```

After confirming that the account can administer the target project, deploy Rules and Indexes with an explicit Project ID:

```sh
./scripts/project-node.sh --npm run deploy:firestore -- --project YOUR_FIREBASE_PROJECT_ID
```

The deployment script stops if `--project` is missing or malformed, or if the Firebase CLI fails. Do not embed a production Project ID in `package.json`, `.firebaserc`, or example configuration.

Reference: [Firebase CLI deployment and `--only firestore`](https://firebase.google.com/docs/cli)

## 8. Build MyTerm Dev with cloud features

When `Config/Local/MyTermCloudConfig.plist` exists, the standard development build includes its four allow-listed runtime fields in the app. The Dev version below is a naming example; replace it with the actual target version:

```sh
./scripts/run-dev-app.sh \
  --version 1.0.22-dev.1 \
  --build "$(date '+%Y%m%d%H%M%S')"
```

After building, check that the file exists without disclosing its contents:

```sh
test -f "build/dev/MyTerm Dev.app/Contents/Resources/MyTermCloudConfig.plist"
```

Without `MyTermCloudConfig.plist`, the app still builds and supports local features, but Google sign-in and sync in Settings report that cloud configuration is missing.

## 9. Manual acceptance checks

Complete at least these cases:

1. Google sign-in succeeds, shows the correct account, and safely restores the session after restarting the app.
2. Existing local hosts and passwords are not uploaded before sync is enabled.
3. Enabling sync creates a passphrase and recovery key. Firestore contains only encrypted documents under the current UID; `connectionLogs` reveals no plaintext host, account, address, source-device, time, or outcome fields.
4. A second Mac using the same Google account and sync passphrase can recover hosts, groups, passwords, and finalized Logs, then establish an actual SSH connection.
5. A different Firebase UID cannot read or write another UID's `users/<UID>/...` paths.
6. Host/group deletions propagate as encrypted tombstones. The receiving Mac creates a local backup before applying them.
7. While device A's SSH connection is active, device B cannot see its in-progress Logs record. After A completes, fails, or cancels the connection, B receives one final record with the source-device name.
8. Offline devices do not re-upload Logs older than 30 days, and expired ciphertext is removed during a subsequent sync.
9. After disabling sync, local SSH, Terminal, Serial, SFTP, and Logs remain usable.

## Troubleshooting

### The app reports missing cloud configuration

Confirm that `scripts/configure-cloud.sh` ran and that `Config/Local/MyTermCloudConfig.plist` existed before building. Adding configuration after a build does not change that app; rebuild it.

### Google OAuth succeeds but Firebase sign-in fails

When Google verification succeeds but the sync service has not enabled the account, “重新嘗試” (Try Again) retries the sync-service sign-in directly for up to 30 minutes while the Google credential remains valid. You can also choose “使用其他 Google 帳號” (Use Another Google Account). Expiry, quitting the app, or signing out requires a new Google sign-in.

The browser message “已收到 Google 回應” only confirms that the authorization response reached the app. Check MyTerm for the final result. If the app requires identity confirmation or additional verification, or reports a disabled account, contact the sync service administrator. An invalid-response message does not mean that local host data was lost; retain the message and report it. Do not assume every sign-in failure means admission is closed.

Check that Firebase Authentication has the Google provider enabled, the OAuth client belongs to the same Project ID, and the Firebase API Key allows calls to the Identity Toolkit and Secure Token APIs.

### Firestore returns permission denied

Check the Firebase CLI account, verify that Rules were deployed to the intended Project ID, and confirm that the data-path UID matches the Firebase ID token. Do not weaken Rules to hide a project or account mismatch.

### Can I commit the API Key or Desktop Client Secret?

A desktop app cannot securely conceal these client-side settings, so they are not the Firestore authorization boundary. This project nevertheless prohibits committing real configuration files. The shared repository contains only examples without real values; production access must rely on Firebase Authentication, Security Rules, and end-to-end encryption.

## RDP profile sync rules

Each Mac upgrading from an older build needs one successful online session restore before subsequent offline launches can show synced RDP cards. The binding stays on the device. Cloud reads and writes still require the usual authentication, sync settings and vault checks. Offline startup requires no new collections or rules deployment.

The `users/{uid}/rdpProfiles/{uuid}` collection is owner-only and accepts versioned ciphertext with retained tombstones. Physical deletion and resurrection are denied. Existing SSH records need no migration. Before enabling sync on a self-hosted service, review and back up current rules, test following section 7, deploy to the intended project and verify the deployed version. Missing rules cause a visible RDP permission error while retaining local settings. For rollback, stop affected writes and restore only the reviewed rule changes while preserving ciphertext.

Native password support uses the existing collection and outer rules. Settings-only records retain schema 1. Schema 2 inside the end-to-end encrypted payload carries the card, password and password revision. No plaintext fields are added. Update all syncing devices before using this format. The local test below covers password changes in both directions, destination changes, password removal and host deletion.

Builds with native RDP history also use rdpConnectionLogs. Deploy and verify the matching Rules first. Only the owner can create, read or delete records. Updates are denied. The client uses server time to clean up ciphertext older than 30 days. Budget for paginated reads per round, creates for missing finalized events and expiration deletes. If permission is denied, RDP log sync fails and the other workers can still run.

With sync enabled and the key available, each round lists RDP documents for the current account in pages of 50, including tombstones. Each pending change adds a conditional write and a read to confirm it. Unchanged documents are not rewritten. Disabling sync stops these queries. Account for each Mac’s sync frequency when estimating usage.

Run the Firestore rules suite first. To verify the real Swift transport, run the first command in a terminal. Once both emulators are ready, run the second in another terminal. Stop the emulators with Control-C. This mode uses an emulator-only test user and 127.0.0.1 on ports 9099 and 8080.

```sh
./scripts/firebase-tools.sh emulators:start --project demo-myterm --only auth,firestore
./scripts/run-rdp-profile-tests.sh --emulator
```

## Command snippet sync rules

Snippets use an independent `users/<UID>/commandSnippets/<UUID>` collection with content encrypted on the Mac. Host, password and Logs collections are unchanged. After updating the source, deploy this repository's Rules using the existing `./scripts/deploy-firestore.sh --project <your-firebase-project-id>` workflow before using the updated app's unified sync switch. Never grant public collection access.

On two updated Macs using the same test account and sync passphrase, enable the single cross-device sync switch in Settings; snippets are included automatically with no separate activation. Use non-sensitive fixtures to verify create, edit, delete and offline conflicts. Before new Rules are deployed, snippets remain local with an incomplete-sync message; existing sync collections remain usable. Older apps do not read or write the snippet collection.

Rules reject cross-UID access, extra plaintext fields, ciphertext over 128 KiB, skipped revisions, physical deletion and resurrection. Additional client capacity checks are not Firebase-wide quota or billing limits. For rollback, preserve encrypted records and tombstones rather than clearing the collection.

## Remote directory bookmark sync

The independent `users/{uid}/sftpBookmarks/{UUID}` collection uses the existing account and end-to-end Master Key, without another sync switch or new indexes. Before using the newer app, self-hosted operators must update Firestore Rules through this guide’s existing deployment workflow; do not add broadly permissive rules. Host, password, Logs and command-snippet collections remain compatible.

On two Macs using the same account, validate remote bookmark creation, renaming, deletion, offline restart and conflict review. Local directory bookmarks must remain device-local. Missing Rules leave bookmark sync incomplete while preserving local content; other data is not cleared. Successful sync has no popup, and the existing Sync Now action includes this worker.

## Case review before tool use

Before loading the CLI, the Firebase wrapper verifies the generic policy contract, project-tool integrity and risks for the actual use; closed cases are not queried. Rules Java retains its relevant security checks, while OS updates are not prerequisites. Ordinary source edits require no extra revision approval; policy changes receive consolidated final PR review. Cloud writes still require explicit authorization. App Google sign-in and sync do not depend on this local CLI.

Before Python security operations, run `scripts/setup-security-tools.sh` to prepare pip and standalone certifi from pinned official wheels/hashes, then independently verify the standalone and pip-vendored CA copies. The official copies may have different versions, but each must match its own pinned version and digest; pip-vendored files are not modified. Monitoring covers source pins and current managed environments. These tools are not bundled in the App, so no App update is required. Reviewed CA trust is scoped to project security entries without changing system trust; see [security maintenance](SECURITY_MAINTENANCE.en.md).

Linux x86_64 CI also uses project-isolated Java: prepare the pinned official archive with `project-java-runtime.py setup` before using the wrapper, without inheriting the runner version.

Java setup also applies the vendor-recommended root removal pinned in `java-trust.json`, verifying the original archive and derived trust store separately. Stop existing project emulators before migration and start them afterward. System CAs remain unchanged; see the [security maintenance guide](SECURITY_MAINTENANCE.en.md#project-java-trust-store-remediation) for the exact scope.
