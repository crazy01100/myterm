#!/bin/zsh
set -euo pipefail
umask 077
cd "$0:A:h:h"
source scripts/swift-build-common.sh
myterm_select_sdk
dir="$(mktemp -d /private/tmp/MyTerm-RDP-trust.XXXXXXXX)"
id="tw.local.MySSHClient.TrustTest.$(/usr/bin/uuidgen)"
/usr/bin/plutil -create xml1 "$dir/Info.plist"
/usr/bin/plutil -insert CFBundleIdentifier -string "$id" "$dir/Info.plist"
src=Sources/MySSHClient
myterm_swiftc -swift-version 5 -parse-as-library -warnings-as-errors -DMYTERM_RDP_P4 -DMYTERM_SELF_TESTS \
    "$src"/Models/{HostProfile,RDPConnectionRequest,RDPProfile,RDPDesktopAttempt,RDPDesktopHistory,ConnectionLogSource}.swift \
    "$src"/Services/{AppPaths,LocalUserAuthentication,KeychainStore,LocalSecretVaultStore,RDPKnownHosts,RDPPasswordVault,RDPProfileStore,RDPFileStorage,RDPFileBridge,RDPDesktopLogin,RDPDesktopProcess,RDPDesktopSessions,RDPDesktopHistoryStore}.swift \
    SelfTests/RDPKnownHostsTests.swift -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __info_plist -Xlinker "$dir/Info.plist" -o "$dir/Trust"
MYTERM_SECRET_VAULT_KEYCHAIN_SERVICE="$id" MYTERM_SECRET_VAULT_FILE="$dir/fixture.enc" \
    /usr/bin/sandbox-exec -p '(version 1)(allow default)(deny network-outbound (remote ip "*:*"))(deny process-fork)' "$dir/Trust"
