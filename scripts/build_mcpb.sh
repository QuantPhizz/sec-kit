#!/usr/bin/env bash
# Package a Claude Desktop `.mcpb` binary bundle from packs/mcpb/manifest.json
# and a built `sec-kit` CLI binary (Spec 03 §4).
#
# Portable across macOS, Linux, and Windows (Git Bash / MSYS).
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

if command -v python3 >/dev/null 2>&1 && python3 --version >/dev/null 2>&1; then
  PYTHON="python3"
elif command -v python >/dev/null 2>&1 && python --version >/dev/null 2>&1; then
  PYTHON="python"
else
  echo "error: python3 or python is required to package .mcpb" >&2
  exit 1
fi

if command -v cygpath >/dev/null 2>&1; then
  MANIFEST="$(cygpath -w "$MANIFEST")"
  BINARY="$(cygpath -w "$BINARY")"
  OUTPUT="$(cygpath -w "$OUTPUT")"
fi

"$PYTHON" - "$MANIFEST" "$BINARY" "$OUTPUT" <<'PY'
import json
import os
import sys
import zipfile

manifest_path, binary_path, out_path = sys.argv[1], sys.argv[2], sys.argv[3]

with open(manifest_path, "rb") as fh:
    manifest_bytes = fh.read()

data = json.loads(manifest_bytes.decode("utf-8"))
assert data.get("manifest_version") == "0.3", f"unexpected manifest_version: {data.get('manifest_version')}"
server = data.get("server", {})
assert server.get("type") == "binary", "server.type must be binary"
assert server.get("entry_point") == "bin/sec-kit", "entry_point must be bin/sec-kit"
mcp_cfg = server.get("mcp_config", {})
assert mcp_cfg.get("args") == ["mcp", "serve"], f"unexpected args: {mcp_cfg.get('args')}"
for key in mcp_cfg.get("env", {}):
    upper = key.upper()
    assert "KEY" not in upper and "SECRET" not in upper and "TOKEN" not in upper, (
        f"secret-like env key forbidden in manifest: {key}"
    )

bin_name = "sec-kit.exe" if binary_path.lower().endswith(".exe") else "sec-kit"
bin_arcname = f"bin/{bin_name}"
if bin_name != "sec-kit":
    data["server"]["entry_point"] = bin_arcname
    data["server"]["mcp_config"]["command"] = f"${{__dirname}}/{bin_arcname}"
    manifest_bytes = (json.dumps(data, indent=2) + "\n").encode("utf-8")

parent = os.path.dirname(os.path.abspath(out_path))
if parent:
    os.makedirs(parent, exist_ok=True)
if os.path.exists(out_path):
    os.remove(out_path)

with open(binary_path, "rb") as fh:
    bin_bytes = fh.read()

with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    m_info = zipfile.ZipInfo("manifest.json", date_time=(2026, 1, 1, 0, 0, 0))
    m_info.compress_type = zipfile.ZIP_DEFLATED
    m_info.external_attr = 0o644 << 16
    zf.writestr(m_info, manifest_bytes)

    b_info = zipfile.ZipInfo(bin_arcname, date_time=(2026, 1, 1, 0, 0, 0))
    b_info.compress_type = zipfile.ZIP_DEFLATED
    b_info.external_attr = 0o755 << 16
    zf.writestr(b_info, bin_bytes)

with zipfile.ZipFile(out_path, "r") as zf:
    names = zf.namelist()
    assert names == ["manifest.json", bin_arcname], f"unexpected archive layout: {names}"
    print(f"manifest OK: {data['name']} v{data['version']}")
    print(f"packaged {out_path} ({os.path.getsize(out_path)} bytes): {names}")
PY
