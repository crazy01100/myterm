#!/bin/zsh
set -euo pipefail
cd "${0:A:h:h}"
work="$PWD/.build/rdp-release/${1:?expected a native build label}"
[[ "$1" =~ '^[a-z][a-z0-9-]{0,31}$' && -d "$work" && "${work:A}" == "$work" && -f "$work/receipt.json" ]]
testdir=$(mktemp -d "$work/tmp/resolution.XXXXXXXX")
/usr/bin/xcrun clang++ -std=c++17 -arch arm64 -mmacosx-version-min=27.0 -Wall -Wextra -Werror \
    -I"$work/freerdp-3.35.1/client/SDL/SDL3" SelfTests/RDPDynamicDisplay.cpp -o "$testdir/display"
/usr/bin/sandbox-exec -p '(version 1)(allow default)(deny network*)(deny process-fork)' "$testdir/display"
