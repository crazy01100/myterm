#!/bin/zsh
set -euo pipefail
umask 077
cd "$0:A:h:h"
source scripts/swift-build-common.sh
myterm_select_sdk
dir="$(mktemp -d /private/tmp/MyTerm-RDP-files.XXXXXXXX)"
trap '[[ -f "$dir/Files" ]] && /bin/unlink "$dir/Files"; /bin/rmdir "$dir"' EXIT
myterm_swiftc -parse-as-library -swift-version 5 -warnings-as-errors -DMYTERM_RDP_P4 -DRDP_DESKTOP_SELFTEST \
    Sources/MySSHClient/Services/{RDPFileStorage,RDPFileBridge}.swift SelfTests/RDPFileTests.swift -o "$dir/Files"
TMPDIR="$dir" /usr/bin/sandbox-exec -p '(version 1)(allow default)(deny network*)(deny process-fork)' "$dir/Files"
