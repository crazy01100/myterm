#!/bin/zsh
set -euo pipefail
project_dir="${0:A:h:h}"
test_dir="$(mktemp -d /private/tmp/MyTerm-file-drop-tests.XXXXXX)"
trap 'rm -rf "$test_dir"' EXIT
cd "$project_dir"
source "$project_dir/scripts/swift-build-common.sh"
myterm_select_sdk
build_dir="$(myterm_swift_build debug "$project_dir/.build" SwiftTerm)"
myterm_test_link_args "$build_dir" SwiftTerm
myterm_swiftc -swift-version 5 -parse-as-library \
    Sources/MySSHClient/Models/LocalTerminalFileDrop.swift \
    Sources/MySSHClient/Models/CommandSnippet.swift \
    Sources/MySSHClient/Views/SnippetGuardedTerminalView.swift \
    Sources/MySSHClient/Views/FileDropTerminalView.swift \
    SelfTests/LocalTerminalFileDropTests.swift \
    "${myterm_link_args[@]}" \
    -o "$test_dir/LocalTerminalFileDropTests"
"$test_dir/LocalTerminalFileDropTests"
