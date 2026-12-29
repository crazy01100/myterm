#!/bin/zsh
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: scripts/run-tests.sh

Runs the core MyTerm self-tests, OAuth loopback tests, and the complete
encryption/synchronization test suite. No App is built or launched.
EOF
}

if (( $# > 0 )); then
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        *)
            print -u2 -- "Unknown option: $1"
            usage >&2
            exit 64
            ;;
    esac
fi

project_dir="${0:A:h:h}"
test_dir="$(mktemp -d /private/tmp/MySSHClient-tests.XXXXXX)"
trap 'rm -rf "$test_dir"' EXIT

cd "$project_dir"
source "$project_dir/scripts/swift-build-common.sh"
myterm_select_sdk
zsh "$project_dir/scripts/run-local-terminal-file-drop-tests.sh"
zsh "$project_dir/scripts/run-ssh-pq-tests.sh"
zsh "$project_dir/scripts/run-protected-credentials-tests.sh"
zsh "$project_dir/scripts/run-rdp-handoff-tests.sh"
zsh "$project_dir/scripts/run-rdp-profile-tests.sh"
myterm_swiftc -swift-version 5 -parse-as-library \
    Sources/MySSHClient/Models/HostProfile.swift \
    Sources/MySSHClient/Models/RDPConnectionRequest.swift \
    Sources/MySSHClient/Models/RDPProfile.swift \
    Sources/MySSHClient/Models/HostEditorDraft.swift \
    SelfTests/HostEditorTests.swift \
    -o "$test_dir/HostEditorTests"
"$test_dir/HostEditorTests"

myterm_swiftc -D MYTERM_SELF_TESTS \
    Sources/MySSHClient/Models/HostProfile.swift \
    Sources/MySSHClient/Models/QuickSSHRequest.swift \
    Sources/MySSHClient/Models/ConnectionLogSource.swift \
    Sources/MySSHClient/Models/ConnectionAuditRecord.swift \
    Sources/MySSHClient/Models/HostGroupMove.swift \
    Sources/MySSHClient/Models/HostTransferDocument.swift \
    Sources/MySSHClient/Models/InventoryDocument.swift \
    Sources/MySSHClient/Models/KnownHostRecord.swift \
    Sources/MySSHClient/Models/SerialConfiguration.swift \
    Sources/MySSHClient/Models/SFTPModels.swift \
    Sources/MySSHClient/Models/SyncModels.swift \
    Sources/MySSHClient/Models/TerminalSessionState.swift \
    Sources/MySSHClient/Models/TerminalSessionPresentation.swift \
    Sources/MySSHClient/Models/TerminalWorkspace.swift \
    Sources/MySSHClient/Services/AppPaths.swift \
    Sources/MySSHClient/Services/SyncDeviceIdentityStore.swift \
    Sources/MySSHClient/Services/ConnectionAuditStore.swift \
    Sources/MySSHClient/Services/AppShortcutStore.swift \
    Sources/MySSHClient/Services/CloudConfiguration.swift \
    Sources/MySSHClient/Services/OAuthSecurity.swift \
    Sources/MySSHClient/Services/GoogleFirebaseAuthClient.swift \
    Sources/MySSHClient/Services/GoogleSignInRetryCredential.swift \
    Sources/MySSHClient/Services/LocalSecretVaultStore.swift \
    Sources/MySSHClient/Services/KeychainStore.swift \
    Sources/MySSHClient/Services/CloudSessionKeychainStore.swift \
    Sources/MySSHClient/Services/LoginPasswordPromptDetector.swift \
    Sources/MySSHClient/Services/SSHLoginPasswordCapture.swift \
    Sources/MySSHClient/Services/PasswordChangeCapture.swift \
    Sources/MySSHClient/Services/SyncBackend.swift \
    Sources/MySSHClient/Services/SyncMutationJournal.swift \
    Sources/MySSHClient/Services/SyncSettingsStore.swift \
    Sources/MySSHClient/Services/HostPlatformDetector.swift \
    Sources/MySSHClient/Services/HostPlatformProbe.swift \
    Sources/MySSHClient/Services/HostConnectionRecency.swift \
    Sources/MySSHClient/Services/SSHConnectionDiagnostics.swift \
    Sources/MySSHClient/Models/SSHPostQuantumPolicy.swift Sources/MySSHClient/Services/SSHCapabilityService.swift Sources/MySSHClient/Models/SSHNegotiatedProtection.swift Sources/MySSHClient/Services/SSHDiagnosticStream.swift Sources/MySSHClient/Services/SSHArgumentBuilder.swift \
    Sources/MySSHClient/Services/SFTPProtocol.swift \
    Sources/MySSHClient/Services/SFTPClient.swift \
    Sources/MySSHClient/Views/TerminalWorkspaceSplitDelegate.swift \
    SelfTests/main.swift \
    -o "$test_dir/MySSHClientSelfTests"
MYTERM_SECRET_VAULT_KEYCHAIN_SERVICE="tw.local.MySSHClient.tests.$$.core" \
MYTERM_SECRET_VAULT_FILE="$test_dir/core-secret-vault.json" \
    "$test_dir/MySSHClientSelfTests"

myterm_swiftc -swift-version 5 -parse-as-library \
    Sources/MySSHClient/Models/TerminalSessionState.swift \
    Sources/MySSHClient/Models/TerminalSessionPresentation.swift \
    Sources/MySSHClient/Models/QuickAction.swift \
    Sources/MySSHClient/Models/RDPConnectionRequest.swift \
    Sources/MySSHClient/Models/RDPProfile.swift \
    Sources/MySSHClient/Models/QuickSSHRequest.swift \
    Sources/MySSHClient/Models/HostProfile.swift \
    Sources/MySSHClient/Services/AppShortcutStore.swift \
    SelfTests/QuickActionTests.swift \
    -o "$test_dir/QuickActionTests"
"$test_dir/QuickActionTests"

myterm_swiftc -swift-version 5 -parse-as-library \
    Sources/MySSHClient/Models/HostProfile.swift \
    Sources/MySSHClient/Services/SFTPHostOpeningController.swift \
    SelfTests/SFTPHostOpeningTests.swift \
    -o "$test_dir/SFTPHostOpeningTests"
"$test_dir/SFTPHostOpeningTests"

myterm_swiftc \
    Sources/MySSHClient/Services/OAuthSecurity.swift \
    Sources/MySSHClient/Services/LoopbackOAuthListener.swift \
    SelfTests/OAuthLoopbackTests.swift \
    -o "$test_dir/OAuthLoopbackTests"
"$test_dir/OAuthLoopbackTests"

myterm_swiftc -swift-version 5 -parse-as-library \
    Sources/MySSHClient/Services/CloudConfiguration.swift \
    Sources/MySSHClient/Services/OAuthSecurity.swift \
    Sources/MySSHClient/Services/GoogleFirebaseAuthClient.swift \
    Sources/MySSHClient/Services/GoogleSignInRetryCredential.swift \
    SelfTests/GoogleFirebaseAuthResponseTests.swift \
    -o "$test_dir/GoogleFirebaseAuthResponseTests"
"$test_dir/GoogleFirebaseAuthResponseTests"

myterm_swiftc -swift-version 5 -parse-as-library \
    Sources/MySSHClient/Services/GoogleSignInRetryCredential.swift \
    SelfTests/GoogleSignInRetryTests.swift \
    -o "$test_dir/GoogleSignInRetryTests"
"$test_dir/GoogleSignInRetryTests"

MYTERM_SECRET_VAULT_TEST_RUN_ID="$$" "$project_dir/scripts/run-crypto-tests.sh"
zsh "$project_dir/scripts/run-sync-reliability-tests.sh"

# Build the full Debug product once and link its real SwiftTerm renderer.
build_dir="$(myterm_swift_build debug "$project_dir/.build")"
myterm_test_link_args "$build_dir" SwiftTerm
myterm_swiftc -parse-as-library \
    SelfTests/LocalProcessLoggingTests.swift \
    "${myterm_link_args[@]}" \
    -o "$test_dir/LocalProcessLoggingTests"
"$test_dir/LocalProcessLoggingTests"

myterm_swiftc \
    Sources/MySSHClient/Views/SnippetGuardedTerminalView.swift \
    SelfTests/SnippetTerminalModeTests.swift \
    "${myterm_link_args[@]}" \
    -o "$test_dir/SnippetTerminalModeTests"
"$test_dir/SnippetTerminalModeTests"

myterm_swiftc \
    Sources/MySSHClient/Views/TerminalFontZoom.swift \
    SelfTests/TerminalFontZoomTests.swift \
    "${myterm_link_args[@]}" \
    -o "$test_dir/TerminalFontZoomTests"
"$test_dir/TerminalFontZoomTests"

myterm_swiftc \
    Sources/MySSHClient/Views/TerminalFontZoom.swift \
    SelfTests/TerminalMouseSelectionTests.swift \
    "${myterm_link_args[@]}" \
    -o "$test_dir/TerminalMouseSelectionTests"
"$test_dir/TerminalMouseSelectionTests"

myterm_swiftc \
    Sources/MySSHClient/Views/TerminalFontZoom.swift \
    Sources/MySSHClient/Views/TerminalOutputTheme.swift \
    Sources/MySSHClient/Views/TerminalMessageHighlight.swift \
    SelfTests/TerminalOutputThemeTests.swift \
    "${myterm_link_args[@]}" \
    -o "$test_dir/TerminalOutputThemeTests"
"$test_dir/TerminalOutputThemeTests"

myterm_swiftc \
    Sources/MySSHClient/Views/TerminalFontZoom.swift \
    Sources/MySSHClient/Views/TerminalOutputTheme.swift \
    Sources/MySSHClient/Views/TerminalMessageHighlight.swift \
    SelfTests/TerminalMessageHighlightTests.swift \
    "${myterm_link_args[@]}" \
    -o "$test_dir/TerminalMessageHighlightTests"
"$test_dir/TerminalMessageHighlightTests"

"$project_dir/scripts/run-sftp-list-tests.sh"
