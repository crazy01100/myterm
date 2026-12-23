#!/bin/zsh
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/swift-build-common.sh
myterm_select_sdk
test_dir="$(mktemp -d /private/tmp/MyTerm-rdp-tests.XXXXXX)"
trap 'rm -rf "$test_dir"' EXIT
mkdir -p .build/rdp-module-cache
myterm_swiftc -swift-version 5 -parse-as-library -module-cache-path .build/rdp-module-cache \
    Sources/MySSHClient/Models/RDPConnectionRequest.swift \
    Sources/MySSHClient/Services/RDPHandoffFiles.swift \
    Sources/MySSHClient/Services/WindowsAppLauncher.swift \
    SelfTests/RDPHandoffTests.swift -o "$test_dir/tests"
"$test_dir/tests" "$@"
