#!/bin/zsh
# Run against a local, verified Native/RDP/build.py output.
set -euo pipefail
cd "${0:A:h:h}"
work="$PWD/.build/rdp-release/${1:?expected a native build label}"
[[ "$1" =~ '^[a-z][a-z0-9-]{0,31}$' && -d "$work" && "${work:A}" == "$work" ]]
stage="$work/desktop"
tree="$work/freerdp-3.35.1"
testdir=$(mktemp -d "$work/tmp/clipboard.XXXXXXXX")
/usr/bin/xcrun clang++ -std=gnu++17 -arch arm64 -mmacosx-version-min=27.0 -fobjc-arc -framework AppKit \
    -I"$tree/client/SDL/SDL3" -I"$tree/include" -I"$stage/include" \
    -I"$tree/winpr/include" -I"$stage/winpr/include" -I"$work/prefix/include" \
    -L"$stage/libfreerdp" -L"$stage/winpr/libwinpr" -L"$work/prefix/lib" \
    -Wl,-rpath,"$stage/libfreerdp" -Wl,-rpath,"$stage/winpr/libwinpr" -Wl,-rpath,"$work/prefix/lib" \
    -lfreerdp3 -lwinpr3 -lSDL3 SelfTests/RDPFileClipboard.mm -o "$testdir/file-channel"
/usr/bin/sandbox-exec -p '(version 1)(allow default)(deny network*)(deny process-fork)' "$testdir/file-channel"
