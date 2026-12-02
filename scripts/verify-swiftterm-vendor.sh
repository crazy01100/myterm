#!/bin/bash
set -euo pipefail
project_dir="$(cd "$(dirname "$0")/.." && pwd)"
revision=222bb3b8dfeeb64ebc37873f5564e5fd241fcbb5
if [[ $# != 1 ]]; then
    echo "Usage: bash scripts/verify-swiftterm-vendor.sh /path/to/upstream-git-checkout" >&2
    exit 64
fi
upstream="$1"
git -C "$upstream" cat-file -e "$revision^{commit}"
snapshot="$(mktemp -d "${TMPDIR:-/tmp}/myterm-swiftterm-audit.XXXXXX")"
# The directory is a freshly created, uniquely named verification snapshot.
trap 'rm -r -- "$snapshot"' EXIT
git -C "$upstream" archive "$revision" Sources/SwiftTerm LICENSE | tar -x -C "$snapshot"
vendor="$project_dir/Vendor/SwiftTerm"
diff <(cd "$snapshot" && find Sources/SwiftTerm -type f | LC_ALL=C sort) \
     <(cd "$vendor" && find Sources/SwiftTerm -type f | LC_ALL=C sort)
cmp "$snapshot/LICENSE" "$vendor/LICENSE"
tag=v1.21.0
[[ "$(git -C "$upstream" rev-parse "$tag^{commit}")" == "$revision" ]]
git -C "$upstream" show "$revision:Sources/SwiftTermBuildInfoGenerator/BuildInfoGenerator.swift" > "$snapshot/generator.swift"
swiftc -parse-as-library "$snapshot/generator.swift" -o "$snapshot/generator"
env -u SWIFTTERM_BUILD_BRANCH SWIFTTERM_BUILD_TAG="$tag" SWIFTTERM_BUILD_COMMIT="$revision" SWIFTTERM_BUILD_DIRTY=true \
    "$snapshot/generator" "$snapshot" "$snapshot/SwiftTermBuildInfo.swift"
cmp "$snapshot/SwiftTermBuildInfo.swift" "$vendor/Sources/SwiftTermBuildInfo.swift"
while IFS= read -r file; do
    case "$file" in
        Sources/SwiftTerm/Mac/MacTerminalView.swift|Sources/SwiftTerm/Apple/AppleTerminalView.swift|Sources/SwiftTerm/LocalProcess.swift)
            diff -u "$snapshot/$file" "$vendor/$file" || [[ $? == 1 ]]
            ;;
        *) cmp "$snapshot/$file" "$vendor/$file" ;;
    esac
done < <(cd "$snapshot" && find Sources/SwiftTerm -type f | LC_ALL=C sort)
echo "Vendor file list, unchanged sources and license verified; review the two renderer and LocalProcess diffs above."
