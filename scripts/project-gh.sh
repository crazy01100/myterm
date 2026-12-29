#!/bin/bash
# Always select the verified project CLI; never fall back to PATH's gh.
set -euo pipefail
project_dir="$(cd "$(dirname "$0")/.." && pwd)"
gh_bin="$("$project_dir/scripts/project-python.sh" -I -B "$project_dir/scripts/project-gh-runtime.py" verify)"
if [[ "${1:-}" == "public-advisory-status" ]]; then
  # A fixed public feed lookup, independent of the operator's or runner's account.
  # Never switch identities on a failed request. All other commands still use gh.
  shift
  unset GH_TOKEN GITHUB_TOKEN
  exec "$project_dir/scripts/project-python.sh" -I -B "$project_dir/scripts/security-public-advisory.py" "$@"
fi
exec "$gh_bin" "$@"
