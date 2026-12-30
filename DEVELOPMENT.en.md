# MyTerm Development and Release Guide

[繁體中文](DEVELOPMENT.md) | **English**

This guide explains how to test source changes, build candidates, and prepare releases without affecting production MyTerm. Build scripts are stored in GitHub so a fresh checkout can reproduce the workflow without depending on a particular AI tool or local activity history.

## Environment and artifact isolation

| Purpose | Fixed output in a checkout | Description |
|---|---|---|
| Production | `/Applications/MyTerm.app` | The stable app for daily use. Development scripts do not modify or replace it. |
| Local testing | `build/dev/MyTerm Dev.app` | Daily development and manual checks. Rebuilt at the same location with separate Bundle ID, Application Support, and vault Keychain service. |
| Candidate | `build/candidates/MyTerm-<version>-build-<build>/MyTerm.app` | A candidate app for RC/production release preparation; never interchangeable with Dev. |
| Release assets | `build/releases/MyTerm-<version>-build-<build>/` | The five versioned files used by a GitHub Draft Release. |

Do not create or use `build/MyTerm.app`. A path with no version or channel makes it easy to confuse a running old app with newly built files. Build and verification scripts reject it.

All apps, ZIPs, test results, and release assets in `build/` are reproducible and excluded from Git. This is a temporary development/release workspace, not a long-term production backup. After GitHub Release, Cloudflare deployment, in-app updating, and manual acceptance all succeed, the five GitHub Release assets are the authoritative copy. Clear the entire `build/` directory and recreate it with the scripts during the next development cycle.

These paths define checkout build and automated verification rules, not hard-coded app runtime requirements. A verified `MyTerm Dev.app` sent to another Mac for manual testing may run from any stable, writable local folder. `~/Applications/MyTerm Dev.app` is recommended; there is no need to recreate `Documents/MySSHClient/build/dev/`. Isolation comes from the app's development Bundle ID, Application Support directory, and Keychain service, not its location. External testing must still record the actual path and verify version, Build, Bundle ID, and signature, without replacing `/Applications/MyTerm.app`.

Google sign-in is isolated by build channel too. Dev/Update Lab must not query or import early production Keychain sessions. The first run with the isolation fix clears only refresh tokens previously imported into that test channel by mistake; production remains untouched. After that one-time cleanup, accounts explicitly signed into Dev are retained in its own vault, and rebuilding the same channel does not repeatedly sign users out.

## Development requirements

- Apple Silicon Mac (arm64)
- macOS 27 or later
- Xcode 27 or compatible Command Line Tools
- The project's pinned Swift Package dependencies

### Native RDP build

`scripts/security-app-licenses.py` includes main app licenses before signing. `Config/Security/app-licenses.json` pins original notices and the corresponding dependency lock files. Review upstream terms, credits and content changes before updating the inventory and policy evidence. Use `verify-app.sh`, `package-app.sh` and signed asset verification to check the bundle, extracted copy and authenticated ZIP respectively. Tests cover both desktop configurations and historical 1.x signature compatibility.

Use an Apple Silicon Mac running macOS 27 or later with the macOS 27 SDK. The SwiftUI macro fallback can select SDK 26.5 for Swift. The minimum OS remains 27.0 for both executables. Save Dev work and quit the installed app before using the Dev script, even for a build without launch. Prepare the project Python and Swift dependencies first.

```sh
./scripts/project-python.sh -I -B scripts/security-rdp.py check
./scripts/project-python.sh -I -B Native/RDP/build.py fetch
./scripts/project-python.sh -I -B Native/RDP/build.py verify
MYTERM_DEV_LOCAL_ONLY=1 MYTERM_NATIVE_RDP=1 ./scripts/run-dev-app.sh --build-only \
  --version 2.0.0-dev.1 --build "$(date '+%Y%m%d%H%M%S')"
```

`fetch` retrieves six pinned archives into `.build/rdp-release/cache`. Keep this cache private for offline builds. On another checkout, place the six original files there and run `verify` again. The isolated desktop compilation uses these inputs without network access. SwiftPM and the security checks have separate prerequisites. To rebuild the desktop alone, replace `verify` with a fresh name such as `local-check`. Each build uses an empty directory.

The default source build retains Windows App. `prepare-release-build.sh` enables the native component for the standard signed candidate. Update Lab stays separate. Validate the build number, arm64, OS floor, packaged libraries, notices, sandbox profile, signatures and embedded digest before and after extraction. If a check fails, stop delivery. Changes to the native lock or patches require a source review, new builds, and [security verification](SECURITY_MAINTENANCE.en.md).

When updating FreeRDP, compare the tag, archive and WinPR source, inspect each patch against its original and new contents, and preserve the upstream fixes. Update the version in the helper packaging and `RDPDesktopProcess.swift` together. Verify two clean offline builds with the same toolchain before reviewing the native prerequisite evidence. A local build receipt cannot authorize a release. See [native applicability](SECURITY_MAINTENANCE.en.md#applicability-of-native-components).

After the offline native build, run `zsh SelfTests/run-rdp-text.sh <build-label>` from the project root. The tests use that build’s patched source, simulated channel and private pasteboard. Verify both directions, direct multiline and long pastes, single delivery and clearing of synthetic passwords, expiry and invalid replies. Use Dev separately to check menus, shortcuts, focus changes and remote policy.

Run `zsh SelfTests/run-rdp-display.sh <build-label>` to test single-desktop limits, resize coalescing, held inputs, expiry and coordinate mapping. Check the remote geometry and new frames with a local peer on both Metal and CPU. Local scaling alone cannot establish remote reflow.

### Swift build tools

[SwiftPM 6.4](https://docs.swift.org/latest/documentation/packagemanagerdocs/6.4/) uses Swift Build by default. App builds and isolated tests share `scripts/swift-build-common.sh`. It checks SwiftUI `@State` in Swift 5 language mode targeting arm64 macOS 27.0. Only when no SDK is specified and the default 27.2 SDK lacks `SwiftUIMacros` will it try an installed macOS 26.5 SDK. An incompatible explicit SDK, any other probe error or a failed build stops the process. Set `SDKROOT` or `DEVELOPER_DIR` for one command if needed. Compatible Command Line Tools and an SDK suffice for this build path.

The scripts build and query `--show-bin-path` with identical SDK, architecture, configuration, dependency lock and scratch arguments. Release packaging reads only the returned directory under `.build-app`. Debug tests link modules and objects from the current layout. Neither searches older caches. Ambiguous paths, outputs outside the scratch directory and mismatched resources stop the build. SwiftTerm copies `Shaders.metal` unchanged for runtime compilation on devices using Metal. This path requires no offline Metal compiler.

For local-only Dev testing, prefix the usual `scripts/run-dev-app.sh` command with `MYTERM_DEV_LOCAL_ONLY=1`. This omits both Firebase and sync configuration files and the hosted service notice from development builds only. Local files and candidate builds are unchanged. Quit the production app before using the Dev launcher.

For a Release compilation check, if the macOS 26.5 SDK is installed and `swift build --help` still lists `native`, run the following from the project root. The native engine is deprecated. Use it only for a compatibility check. Distribution packaging and signing need separate validation.

```sh
sdk="$(xcrun --sdk macosx26.5 --show-sdk-path)" &&
  SDKROOT="$sdk" swift build --build-system native --sdk "$sdk" -c release --arch arm64 \
    --scratch-path .build/arm64-check --disable-automatic-resolution
```

### Terminal component source

The SwiftTerm library runtime is tracked under `Vendor/SwiftTerm`, with local changes for label highlighting, black/white text contrast and macOS drag-selection starts. It is not a build cache. Normal builds do not require downloading a fork or editing `.build/checkouts`. See [SwiftTerm source notes](Vendor/SwiftTerm/UPSTREAM.md) for the upstream revision, MIT license, display/selection and send-diagnostic changes, and upgrade procedure. `Package.resolved` locks only the other remote dependencies.

Before an upgrade, obtain the upstream Git checkout at the documented revision and run `bash scripts/verify-swiftterm-vendor.sh /path/to/upstream-checkout`. It compares the runtime file list, unchanged files, and license, and presents differences in the two renderer files and LocalProcess for review. After upgrading, run the full tests, a clean scratch build, Dev interaction checks, and packaged-resource verification. The app includes `SwiftTerm-LICENSE.txt`.

`SelfTests/TerminalMouseSelectionTests.swift` is included by `run-tests.sh` in the existing isolated regression entry point. It sends down/drag/up events to offscreen SwiftTerm views and checks painted ranges and copied text, including skipped cells, reverse drags, Unicode, wrapping, scrollback, focus cancellation, links and TUI reporting without starting a process. Synthetic events do not replace Dev acceptance of trackpad three-finger and ordinary press-and-drag gestures; split panes, scrolling, zoom and copy/paste must also be checked.

Firebase/OAuth/Cloudflare credentials, Sparkle private keys, and code-signing private keys are not required source files for a normal local build and must never be committed.

## Cloud-feature build modes

| Goal | Firebase/OAuth configuration | Result |
|---|---|---|
| Normal local development | Not required | SSH, Terminal, Serial, SFTP, and local data work; Google sign-in and sync report missing configuration. |
| Build with your own sync backend | Your own Firebase/Google Cloud project | Enables testing Google sign-in, Firestore Rules, and end-to-end encrypted cross-device sync. |
| Official release | Production settings supplied securely by the maintainer on the local Mac | Production settings must not be inferred or obtained from the repository, examples, or CI. |

See [Firebase setup](FIREBASE_SETUP.en.md) for the Console, Desktop OAuth, Firestore, configuration generation, Rules deployment, and acceptance steps. Real settings belong in Git-ignored `Config/Local/`. The shared repository contains only examples without real values, Rules, Indexes, and safe deployment tools.

## Source builds and distribution boundaries

A checkout without `Config/Local/` does not inherit maintainer cloud settings and has no default update feed. Modified or independently distributed apps should use their own services, update source, and signing identity instead of connecting a custom build to the maintainer’s update chain. Desktop client settings in existing packages cannot serve as server-side secrets; see [Firebase setup](FIREBASE_SETUP.en.md).

History cleanup changes commit/tag identifiers and can affect PR diffs and signed feed source bindings. Do not rewrite history or replace signed assets merely to hide paths, public keys, or ordinary identifiers. Removing truly sensitive material requires a separate review of historical references and the update chain.

## Interface text

Keep new screens focused on essential labels, controls, data and current status. Put tutorials and background information in the user documentation. Avoid permanent captions under controls and extra pop-ups. Preserve input prompts, accessibility labels, actionable errors, recovery options and warnings needed to make a decision. Check each state for empty rows, stray icons and unnecessary separators.

## Host editor and RDP development checks

Use `zsh scripts/run-rdp-profile-tests.sh` and `zsh scripts/run-sync-reliability-tests.sh` to check local startup and session recovery. Cover the first online restore after upgrade, offline restarts, switching accounts, revocation, password and history isolation, and encrypted reconciliation after reconnecting. In Dev, allow the account to restore once, then reopen the app and check Hosts and Quick Actions. These checks require no production desktop connection.

Run `scripts/run-rdp-profile-tests.sh` and `scripts/run-sync-reliability-tests.sh` to check initial merge, account switching and scheduling. On two Macs using the same test account, add an RDP host without a remote username. Keep the editing app active and verify RDP and coordinator completion in the same `localChange` round. Bring the receiving app to the foreground, verify the change and test the reverse direction. Leave any unmerged local hosts untouched and verify that they stay local while successful sync times advance.

The isolated suite includes `SelfTests/HostEditorTests.swift` and `SelfTests/QuickActionTests.swift`. In Dev, switch between SSH and RDP. Check the window and shared field positions, separate default and custom ports, usernames, clearing of unsaved passwords and fixed protocols for saved cards. Searching for Windows should return an RDP card only if a searchable field contains that word.

Use an isolated Dev build. Set MYTERM_DEV_LOCAL_ONLY=1 to omit cloud configuration. External RDP uses Microsoft Windows App on macOS regardless of the application filename. Run scripts/run-rdp-handoff-tests.sh and scripts/run-rdp-profile-tests.sh with synthetic data. Add --inspect-client to the former to check Microsoft signing and document support in a logged-in desktop session without opening a connection. Both offline suites run in the isolated regression workflow.

For Dev builds with the native component, verify the desktop title, window order, zero password reads on certificate rejection, native fields, direct login and cancellation. Use an isolated test vault for restart, account and target changes, rejection and removal. Verify that the Windows App handoff contains no password. The build checks the local component package and digest only when native desktop support is selected.

Use synthetic certificates in both appearances to check the lock and app badge, destination, initial collapsed state, expansion and collapse, full fingerprint, local dates and change warning. Test Cancel, Escape, Return, closing the window and Continue Once. Verify the helper signature and pinned manifest after rebuilding.

Run `zsh SelfTests/run-rdp-trust.sh` on the development Mac. It creates a temporary encrypted vault and a unique test Keychain item. Test remembering, cancellation, rotation, blocking and forgetting. Verify on loopback that changed self-signed certificates and changed trusted chains both stop before password access. Older builds cannot enforce local pins or blocks. Disable the native connection path if rolling back.

Run `zsh SelfTests/run-rdp-files.sh` for local storage and framing. Run `zsh SelfTests/run-rdp-file-channel.sh <build-label>` against the verified desktop sources for both CLIPRDR directions. Use separate processes to test ⌘C and ⌘V in both directions, unchanged focus, no confirmation panels, no flash on quick transfers, progress and final acknowledgements in both directions, temporary file expiry and retention of completed Finder copies. Check both digests, clipboard changes, cancellation, interrupted sessions, permission revocation and clean restart. Use only disposable files and an approved destination for manual testing.

The native history cases in SelfTests/RDPLogSyncTests.swift run through scripts/run-rdp-profile-tests.sh. Test offline merges, older records, target changes, origins and status. Follow Firebase Setup to run --emulator for immutable ciphertext and ordering in both directions. If the local emulator omits HTTP Date, first verify that normal sync rejects the response, then test transport with a loopback-only fixture clock. Check device names, failed attempts, normal and interrupted logins, ordering, ⌘K, search and focus on two Macs.

Use only a designated test server for interactive sign-in. Check creation, editing, groups, Quick Actions, opening and cancelling, username transfer, restart, deletion, protected credentials and existing SSH and SFTP behavior. Follow [Firebase setup](FIREBASE_SETUP.en.md) to test two encrypted local clients. Keep server identifiers, credentials and private screenshots out of issue reports.

## Daily development workflow

Run `zsh scripts/run-local-terminal-file-drop-tests.sh` for focused Local Terminal path-drop regression; it is also included in `run-tests.sh`. Private pasteboards, offscreen AppKit/SwiftTerm views, and zsh/bash commands that only print arguments cover special filenames, whole-batch rejection, pane identity/lifetime, prompt and terminal modes, and bracketed paste. This focused entry does not read production data, launch MyTerm, or run vulnerability cases. Actual Finder drops and shared workspace/SFTP interactions still require Dev acceptance.

Before launching MyTerm Dev, verify that the production app has exited. If `/Applications/MyTerm.app` is running, stop the Dev workflow and ask the user to “退出所有工作並關閉正式版本” (exit all work and quit the production app). Only the user closes production; tools must never terminate it. Recheck processes after the user's reply rather than treating a reply or elapsed time as proof.

`run-dev-app.sh` calls the read-only `check-dev-launch.py` gate before stopping/rebuilding Dev and again immediately before launch. A process-query failure also stops the workflow. Do not bypass it through direct open, Finder or Computer Use that launches apps automatically. Users of external test Macs must also quit production first; this is launch ordering, not an app-location requirement. Isolated tests that do not launch an app can continue while waiting.

Run `./scripts/project-python.sh Tests/Security/test_dev_launch_gate.py` to test the gate and a disposable runner, including production starting during a build. Tests never launch or terminate the real production app.

Dev versions follow `target-release-dev.sequence`, such as `1.0.22-dev.1` and `1.0.22-dev.2`. Do not use generic `0.0.0-dev.*` versions for feature-test deliveries. `CFBundleVersion` remains a distinct, increasing timestamp for every build; a version name does not replace Build or channel isolation. Versions in this guide are naming examples and must be adjusted to the actual target when building.

Run sync reliability regression tests independently with `zsh scripts/run-sync-reliability-tests.sh`; the complete `scripts/run-tests.sh` also includes them. Tests use temporary directories, isolated UserDefaults, synthetic backend results, and shortened scheduling intervals to exercise the real coordinator's single schedule, account generations, and JSON-save recovery without production cloud access. The real `CloudAccountStore`, with synthetic sign-in/Keychain dependencies confined to the test executable, covers offline cold launch, no retries before the next cycle, session/data recovery on the next cycle, single-flight requests, disable/sign-out/invalid credentials, and stale responses. Crypto tests also verify that an existing vault initializes without opening Settings.

Manual two-Mac automatic-sync acceptance requires a separate test Google account and the same verified Dev Build. Do not substitute Sync Now for launch, foreground-cycle, or offline-recovery checks. First test launch without opening Settings; only afterward use Account & Sync → Diagnostics → Copy Sync Execution Log to obtain redacted stage evidence. Record both apps' actual identities, triggers, and elapsed times, and keep them active for at least three five-minute cycles. Accelerated single-Mac tests do not establish successful transfer between two Macs.

Quick Action search, result IDs, shortcut migration, temporary SSH address parsing, and password-binding policy cases live in `SelfTests/QuickActionTests.swift`. `SelfTests/main.swift` also checks SSH arguments and the audit-record model for temporary connections. Both run through the isolated entry point below. Panel appearance and focus, IME composition, shortcut recording, main-window drag interactions, and actual SSH authentication, cancellation, and reconnection also require hands-on Dev acceptance.

Saved-host SFTP opening tests live in `SelfTests/SFTPHostOpeningTests.swift` and run through the same isolated entry point. They exercise the real coordinator with synthetic connection state for target reuse, switch confirmation, username cancellation, and inventory/connection changes, without remote connections or credentials. Transfer protection, directory preservation, and shared workspace interactions also require Dev acceptance.

Run `zsh scripts/run-sftp-transfer-tests.sh` for transfer cancellation, staging/replacement, single-queue scheduling, and timing regression tests; the complete isolated entry point includes them. The fake peer is confined to a UUID temporary root. Cases cover missing/wrong extension versions, channel reuse after cancellation, no cleanup without staging ownership, lost commit replies, and process exit. When available, the local native OpenSSH sftp-server also verifies replacement and recursive transfers using temporary data, without remote SSH connections. Real large-file transfers, cancellation, overwrite prompts, and the full-width transfer list still require Dev acceptance.
The full isolated runner also executes SnippetTerminalModeTests against the real SwiftTerm renderer: normal-buffer cursor hide/show, split sequences, alternate buffers, mouse reporting, shell false positives and soft reset. Real top/vim entry and exit still require app acceptance; boolean policy tests are not evidence of actual program behavior.

Command snippet checks run with `zsh scripts/run-command-snippet-tests.sh` and are included in the full isolated entry point. Temporary fixtures cover persistence/reload/failure, corrupt-file preservation, input restrictions, target generations, and shortcuts. Dev acceptance covers sidebar visibility, both split orientations with automatic target following, search/preview target retention, close/reconnect invalidation and reselection, reordering/merging/detaching, PTY resizing, single-line insertion without execution, multiline copying, and native text-field copy/paste.

Run `zsh scripts/run-snippet-sync-tests.sh` for snippet sync coverage; the full isolated runner includes it. It uses independent local stores, synthetic keys, an in-memory backend and intercepted REST responses for conflicts, CAS preconditions, response loss, account switching and migration. Validate Rules with `./scripts/project-node.sh --npm run test:firestore-rules`. If port 8080 is occupied, use a temporary configuration with free loopback ports; tests honor FIRESTORE_EMULATOR_HOST. Do not stop unrelated processes. Deploy compatible additive Rules before releasing the app, after verifying the target project and diff. Two-Mac acceptance includes create/edit/delete, offline conflicts, restart persistence and coexistence with older clients; in-memory tests do not replace it.

The fake SFTP peer must also use the project-validated Python runtime: `run-sftp-security-tests.sh` passes the interpreter selected by `project-python.sh` to the Swift tests, including pre-cancelled connections. A missing startup PID fails the test. Do not hard-code a separate system Python inside tests.

Run `zsh scripts/run-sftp-edit-tests.sh` for external-editor save-back tests, also included in the complete isolated entry point below. Native local SFTP subprocesses, a fake peer and isolated drafts exercise content conflicts, permissions, successive saves, disconnect/restart and uncertain-result recovery without connecting to real hosts. Default-app/Open With launching, real editor saves, quit prompts and shared SFTP interactions still require manual Dev acceptance with disposable files.

Cache lifecycle tests cover explicit close/switch, final disk verification, identical size/mtime and atomic replacement, other connections and legacy jobs, unfinished-work summaries, cancelling close, uncertain outcomes, journal write failures and interrupted cleanup/restart/retry. Cleanup tests use only disposable drafts created by the test process, never existing Dev or production data.

Run automated tests first:

Preparation tests also cover slow download/verification progress, cancellation in both phases, cross-window deduplication, busy messages, reopening on the same connection after cancellation, and cancelling local-copy-only downloads. A sparse 4 GB fixture and local fake server exercise disconnecting blocked reads without downloading user logs.

```sh
./scripts/project-python.sh scripts/run-isolated-tests.py
```

For manual app checks, use the fixed development entry point:

```sh
./scripts/run-dev-app.sh \
  --version 1.0.22-dev.1 \
  --build "$(date '+%Y%m%d%H%M%S')"
```

This entry point:

1. Closes only the test app currently running from `build/dev/MyTerm Dev.app`.
2. Rebuilds at that same fixed location.
3. Verifies version, Build, bundle, and signature.
4. Launches Dev and verifies its actual executable path.

To check compilation and the app bundle without launching the UI:

```sh
./scripts/run-dev-app.sh \
  --version 1.0.22-dev.1 \
  --build "$(date '+%Y%m%d%H%M%S')" \
  --build-only
```

Documentation, comment, or instruction-only changes do not require building or launching Dev. Check links, relevant script syntax, and the Git diff instead.

Commit and push source after feature acceptance. On the primary development Mac, do not move `build/dev/MyTerm Dev.app` into system `/Applications` or use it to replace production. This does not prevent external test Macs from using the recommended per-user `~/Applications/MyTerm Dev.app` location.

Run `zsh scripts/run-sftp-list-tests.sh` for sorting/search regression, also included in the standard isolated test entry point. Isolated UserDefaults, temporary files and a fake SFTP subprocess cover four-column sorting, missing/tied values, Unicode search, selection pruning, navigation and independent pane preferences. Header clicks, light/dark highlights, narrow windows and drag-and-drop still require Dev acceptance.

### Firebase development tool compatibility

Development tools require Node.js 24 LTS (pinned to 24.24.0) and Python 3.12 or later. Run both commands at the repository root after each clean install. Before running the emulator, [prepare the isolated JDK 25](#isolated-base-and-java-on-apple-silicon).

```sh
./scripts/project-node.sh --npm ci --ignore-scripts
./scripts/project-node.sh scripts/verify-firebase-tools.cjs --apply-minimatch
```

The project pins Firebase SDK 13.5.1, CLI 16.0.1, and Rules testing tools 6.0.0. When updating the CLI, review the version-specific minimatch override. Both the CLI and superstatic must resolve minimatch 11.0.25. Both the CLI and node-gyp must resolve tar 8.1.9. The SDK is used only for Rules development tests. The App does not bundle it or enable Crashlytics or OpenTelemetry. CLI regressions cover parent and nested .gitignore rules, stopping on ignore-file read failures, and archive filtering.

The verifier checks the original `firebase-tools/lib/fsAsync.js`, `superstatic/lib/utils/patterns.js`, and resolved dependencies. The existing `--apply-minimatch` flag remains compatible with CI and performs read-only checks. Run `./scripts/project-node.sh --npm run test:development-tools` for the installation and its consumers, then `./scripts/project-node.sh --npm run test:firestore-rules` for the local demo emulator. See [Security maintenance](SECURITY_MAINTENANCE.en.md).

The upstream repository also provides `scripts/invite-sync-user.sh --help` for maintainer administration. It requires local Google Cloud CLI and administrator authorization; it is not an app build dependency or an expansion of the existing Firebase CLI wrapper. Run its isolated safety suite with `./scripts/project-node.sh --test Tests/Security/invite-sync-user.test.mjs`; normal Python test discovery under `Tests/Security` also runs it. Administrator settings, credentials, and private operating notes stay out of Git. This tool is not part of the independent source export.

### UpdateLab test keys

Run `scripts/prepare-local-update-lab.sh` to create a dedicated temporary Ed25519 key pair and two test Apps under `build/update-lab/`. Preparation requires that directory to be absent so it cannot overwrite an active experiment. The private key file has mode 0600 and is managed with the experiment artifacts.

`verify-app.sh` and `package-app.sh` read the test public key only when `--update-lab-key` is explicit. They also require the UpdateLab Bundle ID, isolated data directory, Keychain service, channel flag and cloud-configuration isolation. Other invocations use `Config/Release/SparklePublicKey.txt`. Both the source App and the extracted archive undergo the same checks. After packaging, use `serve-local-update-lab.sh` for the loopback site and `verify-local-update-lab-security.sh` for valid and invalid signatures.

### Source review before development and publication

Verify the policy contract, checkout identity and tools/monitoring results for the actual operation. Ordinary source changes no longer require revision fingerprint approval; required package integrity and risk gates remain. OS updates are outside project monitoring and are not development prerequisites.

### PR baseline approval and pre-merge review

For security policy, trust, permissions or gate changes, consolidate approval of the final PR after implementation and validation. Ordinary documentation, tests and notice cursors have no recurring revision approval. Other authors retain maintainer Approve; self-authored PRs use a formal Review Comment (`MYTERM-POLICY-REVIEW-V2`). This helper only reads/generates text; it does not submit reviews, rerun CI or merge:

```sh
./scripts/project-python.sh scripts/security-source-review.py \
  --pr-review template --pr <PR-number> \
  --expected-head <full-head-SHA> --expected-base <full-base-SHA>
```

Local policy bytes must match the pushed head. The template binds the exact head, base and policy for both author types: use `event=COMMENT` for self-authored PRs and `event=APPROVE` for other authors, always with `commit_id=<full-head-SHA>`. Submit the unchanged body only after explicit maintainer approval and delegation; implementation authorization does not approve future commits. To revoke, add `--review-action revoke` to the same template command and submit a new Review; do not delete or edit old records. A later Review by the owner also prevents reuse of an earlier self-approval; ordinary PR discussion comments do not.

The security workflow separates technical validation, policy approval and final aggregation. After technical success, policy-sensitive PRs wait in the dedicated `policy-approval` environment instead of failing for a missing Review. Configure its maintainer reviewer, disabled administrator bypass, permitted self-approval and PR merge refs before use; store no secrets or variables and do not reuse production. Ordinary PRs and main need no additional policy approval, but the final check still requires technical success and trusted classification; skipped/neutral results cannot bypass it.

Set `decision.codeQL` in `Config/Security/source-review.json` explicitly to `disabled` or `required`. Disabled mode records `not-run-by-policy` and provides no CodeQL static analysis assurance. Required mode checks readable SARIF for Swift, Python, JavaScript/TypeScript and Actions. The maintainer checks Default Setup via the existing GitHub CLI when preparing approval, before merging and before local publication. A mismatch or failed query stops verification. Review mode changes through a policy PR and coordinate them with GitHub settings.

After verifying the technical report and the protected CodeQL policy, obtain one final decision. The same explicit delegation may cover submitting the Review and approving the policy job for that exact run. GitHub calls this native control `Review deployments`; this job performs no deployment. It only verifies Review, exact head/base, technical receipt, GitHub artifact hash and the independent scan-log digest, without reinstalling npm/Java or rerunning regressions or scans. To correct a Review, rerun only failed policy/aggregation jobs, not the whole workflow. Evidence is bound to the same run, actual technical attempt and commits, and must remain within the existing monitor evidence horizon of 48 hours; this is not a risk exception. Changed commits/base or invalid evidence require the corresponding revalidation. Main and publication keep their own required checks.

A revoked approval invalidates an earlier green result. Before merging, check required CI, the analysis policy and unresolved discussions. Run the following verification.

```sh
./scripts/project-python.sh scripts/security-source-review.py \
  --pr-review verify --pr <PR-number> \
  --expected-head <verified-head-SHA> --expected-base <verified-base-SHA>
```

This reads the PR, protected trees and Reviews, checks GitHub Default Setup and the required analysis evidence, then reads Reviews again. Success means the sources and exact approval currently match; `mergeAuthorized=false` explicitly does not attest that all CI passed. Recheck required remote checks/discussions and use normal `gh pr merge --match-head-commit <verified-head-SHA>`, never an admin bypass. Stop and reassess if head or base changes. Introducing the verifier itself requires separate review of the implementation and exact baseline; its own successful return cannot replace maintainer consent. Completed checks do not automatically turn red on revocation, so do not skip this standard pre-merge check. See [security maintenance](SECURITY_MAINTENANCE.en.md#generic-security-source-review) for rules and limitations.



### SSH post-quantum policy validation

Run `zsh scripts/run-ssh-pq-tests.sh` for standalone post-quantum policy/local-capability checks; the core test entry point also includes it. It compiles the real policy, host codecs, arguments and capability runner with temporary AppPaths, using synthetic hosts and local query/timeout/output-limit fixtures. It performs no SSH login, Keychain, cloud, App or vulnerability tests. These checks do not replace real handshake, retry, SFTP or UI acceptance; complete suites/CI remain subject to the task's authorized test scope.

`SelfTests/SSHPostQuantumLoopbackTests.swift` supports separately prepared ordinary localhost handshake, rekey and SFTP protocol validation. This is not App acceptance: use Dev to exercise successful/rejected connections, in-place retry, split panes and SFTP transfers, checking each badge's actual algorithm. Temporary services use independent keys, authorization files and synthetic data, bind only to loopback, and do not enable system Remote Login. Close test connections and services and remove keys afterward. If Dev sync is enabled, confirm the scope of test-host and Logs retention first instead of silently changing the sync switch. Record two-Mac policy sync and per-Mac capability differences separately; local protocol results do not replace them.

### Protected credentials validation

`zsh scripts/run-protected-credentials-tests.sh` checks page authorization deadlines, cancellation and late callbacks, host identity changes, and clipboard ownership. An in-memory RDP test vault covers duplicate names and UUIDs across SSH and RDP, partition changes, conflicts, password rotation and changes during reads. The suite uses synthetic data and a private named pasteboard. It does not read the user's general clipboard or Keychain, request system authentication, access the network, launch the App, or run other test suites. The execution environment must permit AppKit access to the test pasteboard. This entry is included in core regression; the full suite still requires authorization for the current task.

The page integrates HostStore, KeychainStore and RDPProfileStore. Check protocol labels, search, masking, copying, navigation lock and expiry for both SSH and RDP. Its reader cancels queued work and uses synchronous change generations to reject stale replies. Targeted regression includes metadata search, live identity checks and background notification interleavings. Automated checks use synthetic data; agents must not collect real passwords or inspect the user's clipboard as proof of success. System authentication, screen lock/sleep, actual passwords, two-Mac sync and shared toolbar interactions require user acceptance in isolated Dev.

System authentication temporarily takes foreground focus, so a resign notification alone must not cancel an outstanding request. The page separately checks the activated application, exact system authentication-agent identity and path, other windows, and system interruptions. A successful reply may wait up to two seconds for the original window to regain focus; it grants no credential access while waiting. Unknown transitions and expiry leave the page locked; focus loss is not universally ignored during authentication.

For focused Sparkle applicability regression, run `./scripts/security-python.sh -m unittest discover -s Tests/Security -p test_sparkle_applicability.py -v`. It uses synthetic metadata, normally signed inert ZIP fixtures and an in-memory Issue API, without running Sparkle, installing a package or attempting a downgrade. Full CI retains its existing fixed regressions and per-task authorization requirements. Source conditions or an older release cannot substitute for the actual signed delivery.

### Document languages and synchronized maintenance

GitHub's default homepage is the Traditional Chinese [README.md](README.md); the English entry point is [README.en.md](README.en.md). The project's own document pairs are listed below. Current guides provide language links at the top. English documents should link to English counterparts and Chinese documents to Chinese counterparts where available.

| Document | Traditional Chinese | English |
|---|---|---|
| Project introduction | [README.md](README.md) | [README.en.md](README.en.md) |
| Third-party licenses and redistribution notices | [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) | [THIRD_PARTY_NOTICES.en.md](THIRD_PARTY_NOTICES.en.md) |
| Architecture | [ARCHITECTURE.md](ARCHITECTURE.md) | [ARCHITECTURE.en.md](ARCHITECTURE.en.md) |
| Development and releases | [DEVELOPMENT.md](DEVELOPMENT.md) | [DEVELOPMENT.en.md](DEVELOPMENT.en.md) |
| Security design | [SECURITY.md](SECURITY.md) | [SECURITY.en.md](SECURITY.en.md) |
| Firebase setup | [FIREBASE_SETUP.md](FIREBASE_SETUP.md) | [FIREBASE_SETUP.en.md](FIREBASE_SETUP.en.md) |
| Termius migration | [TERMIUS_MIGRATION.md](TERMIUS_MIGRATION.md) | [TERMIUS_MIGRATION.en.md](TERMIUS_MIGRATION.en.md) |
| Update site | [update-site/README.md](update-site/README.md) | [update-site/README.en.md](update-site/README.en.md) |
| UpdateLab beta.2 test notes | [Original Chinese fixture](Resources/UpdateLab/1.0.0-beta.2.md) | [English reading companion](Resources/UpdateLab/1.0.0-beta.2.en.md) |
| Security maintenance | [SECURITY_MAINTENANCE.md](SECURITY_MAINTENANCE.md) | [SECURITY_MAINTENANCE.en.md](SECURITY_MAINTENANCE.en.md) |

When changing project descriptions, features, architecture, security, installation, builds, deployment, or migration instructions, update both languages of each affected document. Contents, commands, configuration keys, data flows, and limitations must agree. Documentation translation does not mean that the app or update website has an English interface. Add English files as `<original-name>.en.md` in the same directory, then update this table and language links. Do not put them in local Git-ignored `docs/`.

The original Chinese UpdateLab file is a historical fixture used by the local update script; the English file is for reading on GitHub only. This table links both versions. Do not add a language bar to the original fixture or change the script's selected language. If test requirements later change the original text, update its English companion too. Already-English upstream documents and original LICENSE/NOTICE files retain their original wording; bilingual maintenance does not justify rewriting third-party content.

Before development, present a plan and acceptance cases for maintainer approval. At the end of the plan, review the Chinese and English files for README, ARCHITECTURE, DEVELOPMENT, SECURITY, FIREBASE_SETUP, TERMIUS_MIGRATION, the update site, and UpdateLab individually, adding LICENSE and asset notices when affected. Record whether each needs an update, why, and what was done. Close the plan only after necessary changes and content/link/language-switch checks are complete; unaffected files may explicitly be marked as requiring no update. Development attribution and image labels must also agree across languages.

MyTerm's original code and documentation use the root [MIT LICENSE](LICENSE). Third-party components and assets retain their own LICENSE/NOTICE files; do not overwrite them when updating project license information.

When upgrading dependencies, refresh the original texts in [Licenses](Licenses/) from the pinned commit or verified upstream archive. Check copyright holders, license choices and additional notices, then update both language versions of the [third-party licenses and redistribution notices](THIRD_PARTY_NOTICES.en.md). Keep public copies for native RDP in [Licenses/RDP](Licenses/RDP/) and the per-file change list in [MyTerm-Changes.txt](Native/RDP/MyTerm-Changes.txt). Before redistribution, check the components and credits in the final ZIP separately.

README brand assets live in `Resources/Readme/`; [NOTICE.md](Resources/Readme/NOTICE.md) records their sources and terms. The OpenAI logo identifies development tools only, using the original black/white versions selected for the color scheme. Do not crop, recolor, or incorporate it into MyTerm's own logo. It is not covered by the project's MIT License. Check both READMEs' presentation and notices when editing the header.

## Build and release scripts

Every main script supports `--help`. Check it when unsure about arguments:

```sh
./scripts/build-app.sh --help
./scripts/release.sh --help
```

| Script | Purpose | Publishes? |
|---|---|---|
| `scripts/run-tests.sh` | Main regression and crypto/sync tests. | No |
| `scripts/run-crypto-tests.sh` | Crypto, vault, and sync tests separately. | No |
| `scripts/configure-cloud.sh` | Generate runtime cloud configuration from local Firebase/Desktop OAuth inputs. | No |
| `scripts/deploy-firestore.sh` | Require an explicit Firebase Project ID and deploy Rules/Indexes. | Yes, only Firestore configuration in the specified project |
| `scripts/run-dev-app.sh` | Safely build, verify, and optionally launch the fixed test app. | No |
| `scripts/build-app.sh` | Lower-level app builder with channel-specific path restrictions. | No |
| `scripts/verify-app.sh` | Verify a specified app's version, Build, architecture, signature, and update settings. | No |
| `scripts/verify-packaged-resources.sh` | Compare platform icons in apps/ZIPs and reject a MyTerm SwiftPM resource accessor that depends on the build machine. | No |
| `scripts/check-release-safety.sh` | Scan release settings, secrets, and unsafe artifacts. | No |
| `scripts/prepare-release-build.sh` | Run tests, build a versioned candidate, and package a ZIP. | No |
| `scripts/package-app.sh` | Package an explicitly specified candidate as a versioned ZIP. | No |
| `scripts/prepare-release-assets.sh` | Create appcast, release notes, checksums, and manifest. | No |
| `scripts/verify-release-assets.sh` | Verify the five GitHub/Cloudflare release assets. | No |
| `scripts/release.sh` | Complete release preparation, creating at most a GitHub Draft Release. | Draft only |
| `scripts/cleanup-build-artifacts.sh` | After full production acceptance, download and verify the five GitHub assets, ensure no app runs from `build/`, and clear local build output. Preview by default; requires `--apply` to act. | No |
| `scripts/prepare-pages-deployment.sh` | Prepare static Cloudflare Pages content from published assets. | No |
| `scripts/verify-public-update-site.sh` | Externally verify the production appcast, downloads, and security headers. | No |

Lower-level scripts support these entry points. Use `run-dev-app.sh` for normal development and `release.sh` for production releases instead of assembling a seemingly equivalent sequence manually.

## App versioning and release decisions

MyTerm uses `Major.Minor.Patch`, based on user impact and compatibility:

- **Patch**: compatible bug/security fixes, performance improvements, or small presentation refinements.
- **Minor**: compatible feature additions/expansions, or deprecation notices while the feature remains usable.
- **Major**: incompatible changes to existing functionality, data formats, synchronization, or platform support; raising the minimum macOS version also belongs here.

Use the highest applicable level for mixed changes. Work size, vulnerability severity, and upstream dependency version numbers do not determine the App level. Judge UI redesigns and data migrations by their actual compatibility impact. CI, tooling, or documentation-only maintenance may need no App release; necessary fixes packaged inside the App still need delivery in a new release.

Reset Patch when increasing Minor, and reset both lower fields when increasing Major; there is no count threshold. Dev/RC versions append a suffix to the target version (such as `1.1.0-dev.1` or `1.1.0-rc.1`), with independently increasing Builds. Apply this policy to future releases without renumbering published versions or overwriting signed assets.

Every release plan records: **current → proposed version | level and reason | compatibility impact and required user actions | whether an App release is needed**. Proceed through the existing workflow after maintainer confirmation. Automation verifies consistency; it does not select the level or publish automatically.

## Release-note content and presentation

Update dialogs show user-visible features/fixes, necessary compatibility, significant known limitations, and actions users must take after updating. Keep test counts, verification procedures, CI, deployment, monitoring and development-tool exceptions in feature plans, CI or security Issues. Continue disclosing security information that directly affects app users.

Do not add a “Validation and maintenance” section to ordinary release notes. Omit the version heading or provide `# MyTerm X.Y.Z` as the first line, matching the target version. Private and public asset scripts share `scripts/render-release-notes.py` to generate signed HTML with one version heading and no website navigation. The app and website use the same concise content and `update-site/assets/release-notes.css`; homepage styling does not apply to release notes.

The renderer preserves author-supplied sections rather than silently removing content. Review their scope when writing notes. Signing and release-validation requirements remain intact. Check narrow layouts, light/dark appearance and scrolling before release, then verify the actual Sparkle update dialog; browser previews do not replace in-app acceptance. Do not overwrite published signed notes or appcasts; template changes take effect with the next authorized release.

## Candidate and release workflow

To build a candidate without creating a GitHub Release, replace `X.Y.Z` with the intended release version:

```sh
./scripts/prepare-release-build.sh \
  --version X.Y.Z-rc.1 \
  --build "$(date '+%Y%m%d%H%M%S')"
```

The full release entry point requires a local release-notes file:

```sh
./scripts/release.sh \
  --version X.Y.Z-rc.1 \
  --build "$(date '+%Y%m%d%H%M%S')" \
  --notes build/release-notes/X.Y.Z-rc.1.md
```

`release.sh` enforces these boundaries:

1. A clean working tree on `main`, with local `HEAD` equal to `origin/main`.
2. Safety scanning, all tests, an arm64 Release build, and stable-signature verification.
3. Creation and re-verification of the five release assets.
4. Stop after creating the GitHub Draft Release.

The five production assets are:

- `MyTerm-<version>-build-<build>-arm64.zip`
- `appcast.xml`
- `release-notes.html`
- `CHECKSUMS.txt`
- `release-manifest.json`

The Draft requires human confirmation before publication. Candidate apps, packaged ZIPs, and assets downloaded again from GitHub undergo the same resource checks. Publishing the GitHub Release triggers `.github/workflows/deploy-update-site.yml`, which checks the downloaded ZIP again before Cloudflare deployment. Production acceptance still requires updating an existing app through Sparkle and completing manual checks; directly replacing `/Applications/MyTerm.app` is not a substitute.

Before publication, use the single entry to download the Draft again, verify signatures, and check the current scan, CI, CodeQL policy and monitor receipt plus the independent execution-log digest. It validates only by default; add `--publish` only with explicit release authorization:

```sh
./scripts/publish-release.sh --version X.Y.Z --build <build>
./scripts/publish-release.sh --version X.Y.Z --build <build> --publish
```

The entry resolves the Draft's numeric ID through the official CLI, then reads that Release by ID rather than using the REST by-tag endpoint, which returns published releases only. It resolves and compares identity and assets before publication; failed queries or changed metadata still stop the operation.

Reviewed tool classifications carry across versions while their conditions hold, without per-version acceptance or 31-day renewal. Unfixed alerts remain visible. Failed checks or mismatched sources/assets still stop release; see [security maintenance](SECURITY_MAINTENANCE.en.md#release-classification-and-delivery-completion). Feature, test or maintenance completion is not production delivery: the version remains unfinished until update acceptance and cleanup are complete.

After all manual acceptance is complete and the corresponding plan is ready to close, run:

```sh
./scripts/cleanup-build-artifacts.sh \
  --version X.Y.Z \
  --build <build> \
  --apply
```

Cleanup accepts only a production version that is GitHub's latest non-Draft, non-prerelease release. It downloads the five assets into a system temporary directory and fully verifies them. It refuses deletion if processes cannot be listed or an app is still running from the checkout's `build/`. It removes only the entire `build/` directory, not `/Applications/MyTerm.app`, Application Support, Keychain, `Config/Local/`, signing/recovery material, or SwiftPM dependency caches.

### Production deployment protection

The update-site workflow runs only in `crazy01100/myterm`. Manual redeployment must select `main` and an existing `release_tag`; release publication can still trigger it from a release tag. The deployment job declares `environment: production`, pins the Node 24 LTS version matching `Config/Security/node-tools.json`, and downloads and verifies existing signed assets before deployment.

An administrator must separately configure required reviewers in GitHub's `production` environment, allow only the `main` branch and `v*` tags, and disallow bypassing protection rules. A sole maintainer may approve deployments they triggered; this is an explicit deployment confirmation, not a second-person review. Declaring an environment does not create approval rules or restrict workflows that do not reference it.

Store `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` as production environment Secrets. An administrator enters the existing values securely, without putting them in source, command records, or Issues. After verifying deployment through that environment, remove repository-level Secrets with the same names so jobs outside production cannot keep using the original credentials. Workflows on older tags may lack the environment binding; redeploy through the current main entry point without changing old tags or signed assets.

These settings must be enabled and verified remotely; source files do not prove enforcement. Before making the repository public or later returning it to private, check whether the current plan supports the required rules and environment Secrets. GitHub Free ignores existing environment protections and Secrets after conversion to private. See [GitHub environment documentation](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments).

## Signing and secrets

Safe to commit:

- Signing and deployment scripts
- Sparkle public keys and public designated-requirement baselines
- Configuration examples without credential values

Never commit:

- Code-signing private keys, `.p12` files, Keychain exports, or encrypted-backup passwords
- Sparkle Ed25519 private keys
- Google OAuth client secrets, Firebase tokens, or Cloudflare tokens
- Production Firebase Project IDs hard-coded into examples, `.firebaserc`, or shared npm scripts
- Sync passphrases, recovery keys, host passwords, or real host inventories
- Local `.env` files, actual Firebase settings, or `build/` output

Shared scripts may describe how to obtain or use local credentials, but must not embed them. Derive personal paths from the project root or pass them as arguments.

## Codex skills and source code

The local `release-myterm` skill is a safety manual for Codex operating MyTerm releases. It is neither a build dependency nor part of this repository.

This guide and script `--help` output are the authoritative GitHub instructions for human developers. Testing, candidate preparation, and Draft creation must be possible using these documents and scripts without installing a Codex skill.

## Troubleshooting

### The app still looks like an old version

Do not rely on the Dock icon or app files on disk. Check the actual executable path, version, and Build first. The correct executable for daily testing in the primary checkout is:

```text
build/dev/MyTerm Dev.app/Contents/MacOS/MySSHClient
```

### Can a test build overwrite production?

No. Development scripts restrict output to `build/dev/`, `build/candidates/`, or `build/update-lab/`. Production changes only through a user-initiated Sparkle update or an explicitly authorized production installation.

### Why is `build/MyTerm.app` prohibited?

It identifies neither development, candidate, nor production and makes it easy to confuse builds on disk with running processes. Scripts reject this path.

### Does the release script publish immediately?

No. `release.sh` creates at most a Draft. Public release, production update-site deployment, and in-app update acceptance have separate human confirmation gates.

Dependency alerts, isolated tests and public-key deployment verification: [Security maintenance](SECURITY_MAINTENANCE.en.md).

Routine advisory monitoring runs every 12 hours without making full regressions a prerequisite for advisory queries. Full fixed regressions remain in PR/main CI and release validation. Temporary Go analysis tools are not prerequisites for development or monitoring; supplier evidence limitations remain distinct from unresolved risks.

Manual security monitoring can enable `refresh_issue_format` to refresh existing bot Issues. See the security maintenance guide for dependency paths, case-specific impact reviews, and preservation of timestamps and comments. This option does not change risk resolution or release gates.

<a id="python-runtime"></a>
## Python tool environment

Security checks, monitoring and deployment preparation pin CI Python to 3.15.3. Both managed venvs record their actual base and OpenSSL; a Python update does not update its dynamically linked OpenSSL. The local Mac uses the separately verified Astral 20261215 / Python 3.15.3 archive; local and CI evidence remain independent.

On Apple Silicon, start with the verified base in the isolated Python section below. The bootstrap script selects the base interpreter before creating both environments. A generic stable Python 3.12 or later remains sufficient for the launcher. The managed Mac and the three pinned CI workflows require CPython 3.15.3. The health workflow stays independent and uses the standard library.

Project administration, tests, and release scripts use an upstream-supported stable Python 3.12 or newer through `./scripts/project-python.sh`. It selects an explicit `MYTERM_PYTHON`, the project environment at `.build/python-runtime/bin/python3`, the project base at `.build/python-base/bin/python3`, or a supported interpreter on PATH, in that order. It rejects versions below 3.12 and does not replace the system Python.

Prepare managed tooling before networked development/security operations:

```sh
./scripts/setup-security-tools.sh
./scripts/project-python.sh scripts/python-toolchain.py inventory
```

To select the initial interpreter, set `MYTERM_SECURITY_PYTHON_BOOTSTRAP=/path/to/python3.15` only for setup. Setup verifies pinned official wheels, updates pip/certifi offline in both project venvs, then installs pinned verification requirements. It does not replace global/shared Python. Even an old ensurepip seed must complete trusted bootstrap after every fresh creation. Normal setup updates in place. Explicit clearing/rebuilding uses `./scripts/project-python.sh scripts/python-toolchain.py setup --rebuild`, followed by setup-security-tools.sh to restore verification requirements; ensure no other process uses the environments.

The general launcher remains available for offline administration. Security network entries require managed tooling and check installed pip, vendored/standalone certifi and CA hashes; repair failures rather than bypass them. Reviewed CA trust is scoped to project security entries, not system trust. Enterprise CA needs require separate review. The minimum Python version is not an upstream support-lifecycle check. See [security maintenance](SECURITY_MAINTENANCE.en.md#python-installation-tools-and-certificate-trust); App users do not need Python.

Use `./scripts/project-node.sh` for Node 24 LTS. If an explicit `MYTERM_NODE` fails validation, the launcher stops. Otherwise, when no override is set, it checks `.build/node-runtime/bin/node` and then each `node` on `PATH` in order. On Apple Silicon, Node must contain an arm64 slice and run as arm64. The launcher skips Intel-only executables and scripts whose architecture cannot be verified. With a version manager, point `MYTERM_NODE` at the actual executable. You can also extract the complete official ARM64 distribution into `.build/node-runtime`.

The selected path applies only to the command and its children. No global PATH or Homebrew changes are needed. Check the selection with `./scripts/project-node.sh -p '[process.execPath, process.version, process.arch]'`. The `./scripts/project-node.sh --npm` entry also checks the exact Node version in `Config/Security/node-tools.json` and verifies the project npm installation.

## Build-time sync service notices

Developer-hosted sync is closed to new users. Existing users retain sync, and source builds support self-hosting. Cloud-configured builds outside Update Lab can embed the local `Config/Local/CloudSyncServiceNotice.txt` as `MyTermCloudSyncServiceNotice`. Keep the file out of Git. Settings shows actual sign-in and sync status and omits the embedded notice. Firebase controls admission. See [Firebase setup](FIREBASE_SETUP.en.md) for verification.

Sign-in response tests live in `SelfTests/GoogleFirebaseAuthResponseTests.swift` and run through `scripts/run-tests.sh` as part of the isolated regression suite. An ephemeral URLSession with URLProtocol intercepts every request to test sign-in failures inside successful HTTP responses, missing fields, privacy boundaries, and normal sign-in, without production cloud access or real credentials.

Thirty-minute retry deadline/clock cases live in `SelfTests/GoogleSignInRetryTests.swift`. `CloudAccountRecoveryTests.swift` exercises the real store for OAuth reuse, single-flight, cancellation, switching, expiry, and persistence boundaries. `GoogleFirebaseAuthResponseTests.swift` uses synthetic transport to retry Firebase with the same Google credential, without waiting half an hour or touching production accounts. The full entry point remains `scripts/run-isolated-tests.py`.

Release helpers check Sparkle against `Package.resolved`, preferring `.build-app` and falling back to `.build` only when versions match. Rebuild the current version if matching tools are missing and keep the original signing baseline. `verify-app.sh` requires Boolean `false` for `SUAllowsPackageUpdates` in new builds. Use isolated UpdateLab builds to test both upgrading an older app and starting a subsequent update from the new one.

### SFTP bookmark validation

`zsh scripts/run-sftp-bookmark-tests.sh` uses temporary stores, synthetic keys/accounts, a memory backend and URLProtocol to validate encryption and merging; the complete isolated runner includes it. `run-sftp-list-tests.sh` covers failed navigation and host identity checks, and `run-sync-reliability-tests.sh` verifies that a failing fourth worker cannot advance whole-round success. New Rules are tested with a local demo emulator, never production data for deletion/conflict fixtures.

After local validation, compare, deploy and read back backward-compatible Rules, then test the same Dev version on two Macs. An external Mac may use a stable writable directory without a checkout; verify its development identity. App creation, management, navigation, busy-state handling, account switching, offline use and conflicts still require interactive acceptance.

For policy-only changes, CI selects `scripts/run-policy-tests.py` using the exact Git diff evaluated by `scripts/security-test-profile.py`. It does not execute npm vulnerability cases and reports that exclusion. Dependency, Rules and App changes retain full verification. See [security maintenance](SECURITY_MAINTENANCE.en.md).

### Isolated base and Java on Apple Silicon

Managed Python environments use the Astral CPython base pinned in `Config/Security/python-runtime.json`. For initial setup, run `./scripts/project-python.sh scripts/setup-project-python.py`, then create the two venvs with `MYTERM_SECURITY_PYTHON_BOOTSTRAP="$PWD/.build/python-base/bin/python3.15" ./scripts/setup-security-tools.sh`. Before rebuilding existing environments, confirm that no process uses them and preserve recovery data. Never overwrite shared or system Python. Verification dependencies are downloaded as pinned official wheels, hash-verified, and installed offline; pip does not perform network package resolution.

Java for Firestore Rules tests uses the official Temurin archive pinned in `Config/Security/java-runtime.json`. Run `./scripts/project-python.sh scripts/project-java-runtime.py setup` to prepare `.build/temurin-<version>/`, without changing Homebrew or global Java. `scripts/project-java.sh` and the Firebase entry verify the complete file inventory, hashes, and trust data before use. Drift stops execution rather than silently repairing or upgrading it. Check the version with `./scripts/project-java.sh -version`. Setup may migrate an existing runtime only when it exactly matches the official source, applying the trust store pinned in `java-trust.json`; unknown modifications are never overwritten.

The original archive, official file manifest and upstream trust-store hash remain pinned separately from the derived `cacerts` hash after removing four designated root identities. This is a project-applied vendor recommendation, not a new upstream release or arbitrary certificate removal. Derivation verifies certificate fingerprints and preserves every other certificate; only default `cacerts` may change, while `blocked.certs` and other JDK files stay unchanged. Stop existing project emulators before migration and restart afterward; ordinary verify is read-only. Retire the measure only after a replacement official archive is confirmed to include the complete remediation; do not restore vulnerable trust data as a routine rollback.

Each pinned JDK and its complete file inventory are installed together in a versioned directory. Previous installations remain available to their original checkout. Full Linux x64 CI runs the loopback Firestore Rules tests with the same verified emulator.

App users do not need Java. Linux x86_64 CI pins a separate official Temurin 25.0.5.1+2 archive in `Config/Security/java-runtime-linux.json`, prepared inside the workspace through the same setup/verify entry before scanning. Mac and Linux archives, file manifests and home paths are verified separately; Linux permits only pinned internal license-document links. CI does not inherit runner Java or change global JAVA_HOME. A local pass does not validate CI; known risks in the pinned version remain alerts. Vendor version schemes differ, so a patch number or the presence of a `blocked.certs` file alone is not proof of remediation.


GitHub CLI uses a project-owned entry: first run `./scripts/project-python.sh -I -B scripts/project-gh-runtime.py setup`, then use `./scripts/project-gh.sh` instead of global `gh` for project operations. `Config/Security/github-cli.json` pins the official archives and complete installed file manifests. Each invocation checks content and permissions, with no PATH fallback on absence or drift. macOS arm64 and CI Linux archives are verified separately. Monitoring, source review, asset downloads, release and cleanup share this entry and existing authentication; Homebrew, the global CLI and login settings are unchanged. The independent health workflow prepares only this pinned tool without installing project pip/npm dependencies or running regressions.

The `scripts/project-gh.sh public-advisory-status` command checks public visibility only for repository and global security advisories. It verifies the project CLI first, then uses the project Python HTTPS client for the fixed GitHub endpoints without operator or workflow tokens. All other GitHub operations retain the verified CLI and its existing permissions.


Official GitHub CLI and Java archive downloads allow at most two extra retries for curl's existing transient-error classes, normally two seconds apart, with a 60-second retry-start window. The existing outer deadlines remain 125/185 seconds respectively, and per-transfer limits remain 120/180 seconds. The 60-second window is not a hard total download deadline. Fixed URLs, HTTPS restrictions, size, hash, manifest and installed-file checks remain unchanged. Download or integrity failures still stop setup; there is no mirror/version fallback or retry after integrity validation fails.

Security applicability regression includes synthetic archive/advisory cases in `Tests/Security/test_pip_applicability.py`, covering source drift, cross-environment misuse, forged decisions and Issue preservation. No new package installation or vulnerability payload is required. New applicability decisions are policy changes reviewed in the consolidated final PR, without a separate source-revision approval.

`Tests/Security/test_runtime_advisories.py` uses synthetic advisory archives and commit responses to verify runtime core queries without installing runtimes or executing vulnerability inputs. A stale aggregate Node index, missing individual records, unknown ranges or incorrect CPython mappings must not produce successful evidence.

Expanded monitoring remediation is tracked separately. The merge workflow explicitly uses `security-audit.py --merge-gate`, preserving original collector risk thresholds and all required query/coverage checks. Audits without a purpose retain the original full gate; publication and deployment use purpose-based classification and current evidence. Neither passing merge checks nor Issue counts establish release readiness. See [security maintenance](SECURITY_MAINTENANCE.en.md) for purposes, evidence and limits.

Use `toolUsePreview` in merge reports to inspect the current tool environments. Candidate, publication and deployment checks each recompute `reviewedToolUses` from current sources, advisories and installed files. For an unverified entry, inspect the reason and every reported origin. Never edit a report or reuse another machine’s evidence.

OpenSSL supplier evidence is cached in `.build/openssl-supplier/` for read-only package verification; libraries are never installed or loaded from this directory. Linux verification uses the runner's existing `dpkg-query`, `dpkg-deb` and `dpkg`. Missing tools or mismatched exact sources remain pending, without ad-hoc installation or version-string overrides. Updating official package pins requires checking vendor checksums, both library contents and per-CVE fix records. Data updates use normal PR review; actual decision or trust changes still require final exact PR approval. macOS retains its existing isolated vendor checks; CI cannot attest local environments.

Full security CI, monitoring and deployment preparation select project-isolated official OpenSSL with `MYTERM_CI_OPENSSL=required`. Before preparing either venv, `project-openssl-runtime.py setup` verifies the pinned deb and writes only the two reviewed libraries to `.build/openssl-runtime/lib`, without running package maintainer scripts. `project-python.sh` and `security-python.sh` share `python-openssl-env.sh`: it checks pinned checksums, rejects symlinks, additional files and custom loader/provider settings, then sets the loader path for this Python subprocess tree. Initial package bootstrap uses the existing curl; subsequent CA/tool validation rechecks actual process mappings. Mismatched isolation stops instead of falling back to system libraries. Independent health checks retain their stdlib-only flow without this preparation prerequisite. Runner-global settings, macOS and the production App are unchanged.

Platform/subset applicability checks read existing managed tools and reviewed source evidence without installing Go or executing inspected bundles. Changes to `project-applicability.json` or `Config/Security/applicability/` require checking actual official artifacts and advisories; package names, versions or missing strings cannot establish absence of affected code. `Tests/Security/test_project_applicability.py` uses synthetic metadata, inert archives and an in-memory Issue API to cover platform/source drift, historical origins, partial failures, closure deduplication and reopening after impact confirmation the same record. Actual applicability/lifecycle policy changes retain final exact PR review; ordinary notice cursors do not acquire a separate revision approval.

The managed macOS base is pinned to Astral 20261215 / CPython 3.15.3. Verify the official asset digest, SHA256SUMS, downloaded bytes and OpenSSL floor. Before replacing a base, ensure neither managed environment is in use, retain a recoverable copy, and recreate both venvs from the new base. Pinned pip and independent/vendored certifi versions remain governed by their separate checks.

The base installer checks the exact archive, native arm64 architecture, standard CPython build and installed path. The download cache key includes the version and SHA-256. Before a transition, stop processes using these environments and keep a private backup of the base, both environments, download caches, wheel sets, install manifest and matching configuration. Recreate both environments from the selected base in their final paths. Verify the inventory, CA bundles, OpenSSL and signature checks before use. To recover, restore the matching code and the entire backup to the original absolute paths. Never run moved environments or mix versions. A return to an affected runtime requires a new risk assessment.

`Config/Security/usage-applicability.json` and `applicability/project-usage.json` record evidence for defined project entry paths. Workflow, consumer, official-tool or advisory changes require reassessment, not merely updated hashes to pass checks; new or unknown entry paths cannot inherit the conclusion. `test_usage_applicability.py` uses inert archives, synthetic metadata and an in-memory Issue API for drift rejection, per-origin versions, deduplication and reopening after impact confirmation, without new exploit inputs. Actual decision changes use one final exact PR review rather than per-finding revisions.

Tool-version candidates remain in the existing review aggregate, separately from independent remediation Issues and release blocking. Raw matches stay intact; concrete delivery risks and required source/signature/CI/receipt failures still block. Reviewed preannouncements retain awaiting-details notification only while their source and content remain unchanged. Candidate transfer is not a package fix or an expiry waiver; see [Security maintenance](SECURITY_MAINTENANCE.en.md).

Run the picomatch usage and lifecycle checks with `./scripts/security-python.sh -m unittest discover -s Tests/Security -p test_picomatch_applicability.py -v`. They use inert archives, synthetic metadata, and an in-memory Issue API; they execute neither globs nor vulnerability inputs. Real verification reads lock-integrity-matching official archives from the project npm cache and compares installed sources. Missing cache evidence or source drift requires restoring the standard pinned installation and verification, never skipping the check. Full fixed regressions and CI still require task-specific authorization.

Official-withdrawal lifecycle checks also use synthetic data: a reviewed withdrawal is recorded explicitly without closing Issue #220 before health verification. Republication, reinstatement, or invalid evidence restores checks and triggers a warning. Reopening requires confirmed impact. Other advisories, raw risks, and required gates remain unchanged by this single-advisory handling.
