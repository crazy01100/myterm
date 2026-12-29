#!/bin/zsh
set -euo pipefail
project_dir="${0:A:h:h}"
test_dir="$(mktemp -d /private/tmp/MyTerm-rdp-profile-tests.XXXXXX)"
trap 'rm -rf "$test_dir"' EXIT
cd "$project_dir"
source "$project_dir/scripts/swift-build-common.sh"
myterm_select_sdk
build_dir="$(myterm_swift_build debug "$project_dir/.build" Sodium)"
myterm_test_link_args "$build_dir" Sodium
myterm_swiftc -DMYTERM_SELF_TESTS -DMYTERM_RDP_P4 -swift-version 5 -parse-as-library \
 Sources/MySSHClient/Models/SFTPDirectoryBookmark.swift \
 Sources/MySSHClient/Models/SFTPBookmarkSync.swift \
 Sources/MySSHClient/Models/SyncModels.swift \
 Sources/MySSHClient/Models/VaultCryptoModels.swift \
 Sources/MySSHClient/Services/AppPaths.swift \
 Sources/MySSHClient/Models/RDPConnectionRequest.swift \
 Sources/MySSHClient/Models/RDPProfile.swift \
 Sources/MySSHClient/Services/RDPLocalPasswordVault.swift \
 Sources/MySSHClient/Services/RDPPasswordVault.swift \
 Sources/MySSHClient/Services/RDPProfileStore.swift \
 Sources/MySSHClient/Services/SyncSettingsStore.swift \
 Sources/MySSHClient/Services/AutomaticSyncCoordinator.swift \
 Sources/MySSHClient/Services/SyncDiagnosticsJournal.swift \
 Sources/MySSHClient/Services/VaultCrypto.swift \
 Sources/MySSHClient/Services/VaultMasterKeyStore.swift \
 Sources/MySSHClient/Services/LocalSecretVaultStore.swift \
 Sources/MySSHClient/Services/KeychainStore.swift \
 Sources/MySSHClient/Services/CloudSessionKeychainStore.swift \
 Sources/MySSHClient/Services/RDPSync.swift \
 Sources/MySSHClient/Services/FirestoreBookmarkBackend.swift \
 Sources/MySSHClient/Models/HostProfile.swift \
 Sources/MySSHClient/Models/ConnectionLogSource.swift \
 Sources/MySSHClient/Models/ConnectionAuditRecord.swift \
 Sources/MySSHClient/Models/RDPDesktopHistory.swift \
 Sources/MySSHClient/Models/LocalConnectionTimeline.swift \
 Sources/MySSHClient/Services/ConnectionAuditSyncCodec.swift \
 Sources/MySSHClient/Services/FirestoreConnectionAuditBackend.swift \
 Sources/MySSHClient/Services/RDPDesktopHistoryStore.swift \
 Sources/MySSHClient/Services/RDPLogSync.swift \
 SelfTests/RDPLogSyncTests.swift \
 SelfTests/RDPProfileTests.swift \
 "${myterm_link_args[@]}" \
 -o "$test_dir/tests"
MYTERM_SECRET_VAULT_FILE="$test_dir/rdp-vault.json" \
MYTERM_SECRET_VAULT_KEYCHAIN_SERVICE="tw.local.MySSHClient.tests.$$.rdp" \
"$test_dir/tests" "$@"
