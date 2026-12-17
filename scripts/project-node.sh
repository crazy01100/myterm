#!/bin/bash
# Keep project Node/npm on the reviewed Node 24 LTS line.
set -euo pipefail
project_dir="$(cd "$(dirname "$0")/.." && pwd)"
required_arch=""
# A shell running under Rosetta can also start native arm64 programs.
if [[ "$OSTYPE" == darwin* ]] && { [[ "$MACHTYPE" == arm64-* ]] || /usr/bin/arch -arm64 /usr/bin/true 2>/dev/null; }; then
  required_arch=arm64
fi

node_bin=""
select_project_node() {
  local candidate="$1" compatible
  [[ -f "$candidate" && -x "$candidate" ]] || return 1
  node_command=("$candidate")
  if [[ -n "$required_arch" ]]; then
    # Inspect the binary before running even a version probe.
    /usr/bin/lipo -verify_arch arm64 "$candidate" >/dev/null 2>&1 || return 1
    node_command=(/usr/bin/arch -arm64 "$candidate")
  fi
  compatible="$("${node_command[@]}" -p '
    const arch = process.argv[1];
    /^24\./.test(process.versions.node) && (!arch || process.arch === arch)
  ' "$required_arch" 2>/dev/null)" || return 1
  [[ "$compatible" == true ]] || return 1
  node_bin="$candidate"
}

if [[ -n "${MYTERM_NODE:-}" ]]; then
  if ! select_project_node "$(command -v -- "$MYTERM_NODE" || true)"; then
    echo "MYTERM_NODE must select a Node 24 LTS executable${required_arch:+ ($required_arch)}." >&2
    exit 69
  fi
elif ! select_project_node "$project_dir/.build/node-runtime/bin/node"; then
  # The first PATH match may be Intel-only or a different Node major.
  while IFS= read -r candidate; do
    if select_project_node "$candidate"; then break; fi
  done < <(type -ap node || true)
  if [[ -z "$node_bin" ]]; then
    echo "Node 24 LTS${required_arch:+ ($required_arch)} required. Set MYTERM_NODE or use .build/node-runtime. See DEVELOPMENT.md." >&2
    exit 69
  fi
fi
export PATH="$(dirname "$node_bin"):$PATH"
if [[ "${1:-}" == "--npm" ]]; then
  shift
  "${node_command[@]}" -e 'const p=require(process.argv[1]); if(process.versions.node!==p.nodeVersion) { console.error("Selected Node differs from the reviewed npm toolchain."); process.exit(69); }' "$project_dir/Config/Security/node-tools.json"
  npm_cli="$("$project_dir/scripts/project-python.sh" -B "$project_dir/scripts/node-toolchain.py" verify)"
  export PATH="$(dirname "$npm_cli"):$PATH"
  exec "${node_command[@]}" "$npm_cli" "$@"
fi
exec "${node_command[@]}" "$@"
