#!/bin/zsh
set -euo pipefail

project_dir="${0:A:h:h}"
target_app=""

usage() {
    echo "Usage: scripts/check-release-safety.sh [--app /path/to/MyTerm.app]"
}

while (( $# > 0 )); do
    case "$1" in
        --app)
            (( $# >= 2 )) || { echo "Missing value for --app" >&2; exit 64; }
            target_app="$2"
            shift 2
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 64
            ;;
    esac
done

cd "$project_dir"
export LC_ALL=C
unset GREP_OPTIONS
failures=0

fail() {
    echo "ERROR: $*" >&2
    failures=$((failures + 1))
}

require_ignore() {
    local candidate_path="$1"
    if [[ -e .git || -L .git ]]; then
        if ! /usr/bin/git check-ignore -q -- "$candidate_path"; then
            fail "$candidate_path is not protected by .gitignore"
        fi
        return
    fi

    # R5 才會初始化 Git；在那之前先確認必要的目錄規則存在。
    if [[ "$candidate_path" == Config/Local/* ]]; then
        /usr/bin/grep -Fqx "/Config/Local/" .gitignore || fail "$candidate_path is not protected by .gitignore"
    elif [[ "$candidate_path" == Exports/* ]]; then
        /usr/bin/grep -Fqx "/Exports/" .gitignore || fail "$candidate_path is not protected by .gitignore"
    else
        fail "cannot prove that $candidate_path is protected by .gitignore"
    fi
}

require_ignore "Config/Local/GoogleOAuthClient.json"
require_ignore "Config/Local/GoogleService-Info.plist"
require_ignore "Config/Local/MyTermCloudConfig.plist"

# Only grep's exit 1 means a clean batch. Never print matching source lines.
scan_batch() {
    local pattern="$1" rc
    shift
    if /usr/bin/grep -aEl -e "$pattern" -- "$@" >&2; then
        return 1
    else
        rc=$?
        if (( rc != 1 )); then
            print -u2 -- "Source scan failed (grep exit $rc)."
            return 1
        fi
    fi
    return 0
}

# Both producers use NUL delimiters. Keep pipefail active so an incomplete
# listing cannot be mistaken for a successful scan of its first few files.
scan_candidates() {
    local pattern="$1" file
    local -a batch=()
    local count=0
    while IFS= read -r -d '' file; do
        if [[ ! -f "$file" || -L "$file" || ! -r "$file" ]]; then
            print -u2 -- "Invalid or unreadable scan candidate: ${(q)file}"
            return 1
        fi
        # A file literally named "-" must not let grep read the input pipe.
        batch+=("./$file")
        (( ++count ))
        if (( ${#batch} == 64 )); then
            scan_batch "$pattern" "${batch[@]}" || return 1
            batch=()
        fi
    done
    if [[ -n "$file" ]] || (( count == 0 )); then
        print -u2 -- "Empty or truncated source list."
        return 1
    fi
    if (( ${#batch} )); then
        scan_batch "$pattern" "${batch[@]}" || return 1
    fi
    print -r -- "$count"
}

if swift_count="$(/usr/bin/find Sources/MySSHClient -name '*.swift' -print0 | scan_candidates 'Bundle[.]module')"; then
    print -r -- "Checked $swift_count Swift sources for Bundle.module."
else
    fail "Swift scan failed or found Bundle.module. Use Bundle.main for packaged resources."
fi

for exported_file in Exports/**/*(N.); do
    require_ignore "$exported_file"
done

secret_pattern='-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY-----|AIza[0-9A-Za-z_-]{35}|GOCSPX-[0-9A-Za-z_-]{20,}|ya29\.[0-9A-Za-z._-]{20,}|1//[0-9A-Za-z_-]{20,}|gh[pousr]_[0-9A-Za-z]{36,}|github_pat_[0-9A-Za-z_]{50,}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{20,}'
list_source_candidates() {
    if [[ -e .git || -L .git ]]; then
        /usr/bin/git ls-files -z --cached --others --exclude-standard
    else
        /usr/bin/find . \
            \( -type d \( -path './.git' -o -path './.build' -o -path './.build-*' \
                -o -path './build' -o -path './DerivedData' -o -path './node_modules' \
                -o -path './.npm-cache' -o -path './.firebase' -o -path './firebase-emulator-data' \
                -o -path './Config/Local' -o -path './Exports' \) -prune \) -o \
            \( ! -type d ! -name '*.zip' ! -name '*.dmg' ! -name '*.pkg' ! -name '*.log' -print0 \)
    fi
}

if source_count="$(list_source_candidates | scan_candidates "$secret_pattern")"; then
    print -r -- "Checked $source_count source candidates for credential patterns."
else
    fail "Credential scan failed or found high-confidence credential material in source candidates."
fi

if [[ -n "$target_app" ]]; then
    if [[ ! -d "$target_app" || -L "$target_app" ]]; then
        fail "Missing or redirected app bundle: $target_app"
    else
        forbidden_names=(
            "*.p8" "*.p12" "*.key" "*.mobileprovision" "*.provisionprofile"
            ".env" ".env.*" "*recovery-key*" "GoogleOAuthClient.json"
        )
        forbidden_tests=( -path '*/Config/Local/*' -o -path '*/Exports/*' )
        for pattern in "${forbidden_names[@]}"; do
            forbidden_tests+=( -o -name "$pattern" )
        done
        if ! forbidden="$(/usr/bin/find "$target_app" \( "${forbidden_tests[@]}" \) -print -quit)"; then
            fail "Could not inspect the app bundle."
        elif [[ -n "$forbidden" ]]; then
            fail "Forbidden file or directory in the app bundle."
        fi
    fi
fi

if (( failures > 0 )); then
    echo "Release safety check failed with $failures issue(s)." >&2
    exit 1
fi

echo "Release safety check passed."
