#!/bin/zsh
set -euo pipefail
project_dir="${0:A:h:h}"
test_dir="$(mktemp -d /private/tmp/MyTerm-snippet-sync-tests.XXXXXX)"
trap 'rm -rf "$test_dir"' EXIT
cd "$project_dir"
source "$project_dir/scripts/swift-build-common.sh"
myterm_select_sdk
build_dir="$(myterm_swift_build debug "$project_dir/.build" Sodium)"
myterm_test_link_args "$build_dir" Sodium
myterm_swiftc -swift-version 5 -parse-as-library \
 Sources/MySSHClient/Models/CommandSnippet.swift \
 Sources/MySSHClient/Models/CommandSnippetSync.swift \
 Sources/MySSHClient/Models/SyncModels.swift \
 Sources/MySSHClient/Models/VaultCryptoModels.swift \
 Sources/MySSHClient/Services/AppPaths.swift \
 Sources/MySSHClient/Services/CommandSnippetStore.swift \
 Sources/MySSHClient/Services/VaultCrypto.swift \
 Sources/MySSHClient/Services/VaultMasterKeyStore.swift \
 Sources/MySSHClient/Services/LocalSecretVaultStore.swift \
 Sources/MySSHClient/Services/KeychainStore.swift \
 Sources/MySSHClient/Services/CommandSnippetSyncCodec.swift \
 Sources/MySSHClient/Services/FirestoreSnippetBackend.swift \
 Sources/MySSHClient/Services/SnippetSyncEngine.swift \
 SelfTests/SnippetSyncTests.swift \
 "${myterm_link_args[@]}" \
 -o "$test_dir/tests"
"$test_dir/tests"
