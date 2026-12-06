#!/usr/bin/env bash
# Package a Claude Desktop `.mcpb` binary bundle from packs/mcpb/manifest.json
# and a built `sec-kit` CLI binary (Spec 03 §4).
#
# Usage: scripts/build_mcpb.sh <path-to-sec-kit-binary> [output.mcpb]

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MANIFEST="$ROOT/packs/mcpb/manifest.json"
BINARY="${1:-}"
OUTPUT="${2:-$ROOT/target/sec-kit.mcpb}"

if [ -z "$BINARY" ] || [ ! -f "$BINARY" ]; then
  echo "Usage: $0 <path-to-sec-kit-binary> [output.mcpb]" >&2
  exit 1
fi

if [ ! -f "$MANIFEST" ]; then
  echo "error: manifest not found at $MANIFEST" >&2
  exit 1
fi

# Validate manifest schema invariants before packaging.
python3 - "$MANIFEST" <<'PY'
import json, sys
path = sys.argv[1]
data = json.load(open(path, encoding="utf-8"))
assert data.get("manifest_version") == "0.3", f"unexpected manifest_version: {data.get('manifest_version')}"
server = data.get("server", {})
assert server.get("type") == "binary", "server.type must be binary"
assert server.get("entry_point") == "bin/sec-kit", "entry_point must be bin/sec-kit"
mcp_cfg = server.get("mcp_config", {})
assert mcp_cfg.get("args") == ["mcp", "serve"], f"unexpected args: {mcp_cfg.get('args')}"
env = mcp_cfg.get("env", {})
for key in env:
    assert "KEY" not in key.upper() and "SECRET" not in key.upper() and "TOKEN" not in key.upper(), (
        f"secret-like env key forbidden in manifest: {key}"
    )
print(f"manifest OK: {data['name']} v{data['version']}")
PY

STAGE="$(mktemp -d)"
cleanup() { rm -rf "$STAGE"; }
trap cleanup EXIT

mkdir -p "$STAGE/bin"
cp "$MANIFEST" "$STAGE/manifest.json"

BIN_NAME="sec-kit"
case "$BINARY" in
  *.exe) BIN_NAME="sec-kit.exe" ;;
esac
cp "$BINARY" "$STAGE/bin/$BIN_NAME"
chmod 755 "$STAGE/bin/$BIN_NAME"

mkdir -p "$(dirname "$OUTPUT")"
rm -f "$OUTPUT"

python3 - "$STAGE" "$OUTPUT" <<'PY'
import os, sys, zipfile
stage, out_path = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for root, dirs, files in os.walk(stage):
        dirs.sort()
        for name in sorted(files):
            full = os.path.join(root, name)
            rel = os.path.relpath(full, stage)
            info = zipfile.ZipInfo(rel, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            mode = os.stat(full).st_mode & 0o777
            info.external_attr = (mode << 16)
            with open(full, "rb") as fh:
                zf.writestr(info, fh.read())
with zipfile.ZipFile(out_path, "r") as zf:
    names = zf.namelist()
    assert "manifest.json" in names, "manifest.json missing from .mcpb"
    assert any(n.startswith("bin/sec-kit") for n in names), "bin/sec-kit missing from .mcpb"
    print(f"packaged {out_path} ({os.path.getsize(out_path)} bytes): {names}")
PY
