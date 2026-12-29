#!/bin/zsh
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: scripts/run-crypto-tests.sh

Runs the MyTerm local secret vault, end-to-end encryption, Firebase backend,
metadata/password baseline, and synchronization planner tests. No App is
built or launched.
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
test_dir="$(mktemp -d /private/tmp/MySSHClient-crypto-tests.XXXXXX)"
trap 'rm -rf "$test_dir"' EXIT

cd "$project_dir"
source "$project_dir/scripts/swift-build-common.sh"
myterm_select_sdk
build_dir="$(myterm_swift_build debug "$project_dir/.build" Sodium)"
myterm_test_link_args "$build_dir" Sodium
myterm_swiftc \
    -D MYTERM_SELF_TESTS \
    Sources/MySSHClient/Models/SyncModels.swift \
    Sources/MySSHClient/Models/HostProfile.swift \
    Sources/MySSHClient/Models/HostGroupMove.swift \
    Sources/MySSHClient/Models/HostTransferDocument.swift \
    Sources/MySSHClient/Models/ConnectionLogSource.swift \
    Sources/MySSHClient/Models/ConnectionAuditRecord.swift \
    Sources/MySSHClient/Models/InventoryDocument.swift \
    Sources/MySSHClient/Models/FirestoreMetadataSnapshot.swift \
    Sources/MySSHClient/Models/VaultCryptoModels.swift \
    Sources/MySSHClient/Services/AppPaths.swift \
    Sources/MySSHClient/Services/HostStore.swift \
    Sources/MySSHClient/Services/HostConnectionRecency.swift \
    Sources/MySSHClient/Services/LocalSecretVaultStore.swift \
    Sources/MySSHClient/Services/KeychainStore.swift \
    Sources/MySSHClient/Services/VaultMasterKeyStore.swift \
    Sources/MySSHClient/Services/VaultCrypto.swift \
    Sources/MySSHClient/Services/VaultEnvelopeStore.swift \
    Sources/MySSHClient/Services/VaultSetupStore.swift \
    Sources/MySSHClient/Services/CloudConfiguration.swift \
    Sources/MySSHClient/Services/OAuthSecurity.swift \
    Sources/MySSHClient/Services/GoogleFirebaseAuthClient.swift \
    Sources/MySSHClient/Services/GoogleSignInRetryCredential.swift \
    Sources/MySSHClient/Services/FirestoreVaultBackend.swift \
    Sources/MySSHClient/Services/MetadataSyncCodec.swift \
    Sources/MySSHClient/Services/FirestoreMetadataBackend.swift \
    Sources/MySSHClient/Services/ConnectionAuditSyncCodec.swift \
    Sources/MySSHClient/Services/FirestoreConnectionAuditBackend.swift \
    Sources/MySSHClient/Services/PasswordSync.swift \
    Sources/MySSHClient/Services/SyncDeviceIdentityStore.swift \
    Sources/MySSHClient/Services/MetadataSyncBaselineStore.swift \
    Sources/MySSHClient/Services/MetadataManualSync.swift \
    Sources/MySSHClient/Services/MetadataSyncPreview.swift \
    SelfTests/HostRecencySyncTests.swift \
    SelfTests/HostSyncNoticeTests.swift \
    SelfTests/VaultCryptoTests.swift \
    "${myterm_link_args[@]}" \
    -o "$test_dir/VaultCryptoTests"
MYTERM_SECRET_VAULT_KEYCHAIN_SERVICE="tw.local.MySSHClient.tests.${MYTERM_SECRET_VAULT_TEST_RUN_ID:-$$}.crypto" \
MYTERM_SECRET_VAULT_FILE="$test_dir/crypto-secret-vault.json" \
    "$test_dir/VaultCryptoTests"
