#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND="${1:-}"
if [[ -z "$BACKEND" ]]; then
  case "$(uname -s)" in
    Darwin) BACKEND="metal" ;;
    *) BACKEND="cpu" ;;
  esac
fi

metadata="$("$ROOT/bin/cargo" metadata --locked --manifest-path "$ROOT/desktop/src-tauri/Cargo.toml" --features mesh-llm --format-version 1)"
SDK_MANIFEST="$(python3 -c '
import json,sys
packages = [p for p in json.load(sys.stdin)["packages"] if p["name"] == "mesh-llm-sdk"]
if len(packages) != 1:
    sys.exit("expected exactly one locked MeshLLM SDK")
print(packages[0]["manifest_path"])
' <<<"$metadata")"
MESH_ROOT="$(git -C "$(dirname "$SDK_MANIFEST")" rev-parse --show-toplevel)"

"$MESH_ROOT/scripts/build-skippy-runtime.sh" --profile debug --backend "$BACKEND" >&2
RUNTIME_DIR="$MESH_ROOT/target/debug/native-runtimes"
if ! compgen -G "$RUNTIME_DIR/*/manifest.json" >/dev/null; then
  echo "No Skippy runtime manifest in $RUNTIME_DIR" >&2
  exit 1
fi
printf '%s\n' "$RUNTIME_DIR"
