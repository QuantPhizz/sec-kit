#!/usr/bin/env bash
# Release checklist for Sec-Kit (Spec 05 §6, updated for v0.2.0).
#
# Verifies published artifacts for the current platform on a clean VM with
# zero developer tooling required (no Rust/Cargo/Node needed):
#   - SHA-256 checksums (supports partial single-platform downloads)
#   - Platform signing / notarization / Sigstore verification
#   - .mcpb bundle manifest + layout check
#   - Offline CLI scan + redaction + PDF Blueprint smoke test
#
# Usage:
#   scripts/release_checklist.sh [--allow-unsigned] <artifact-dir>

set -euo pipefail

ALLOW_UNSIGNED=0
ARTIFACT_DIR=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --allow-unsigned)
      ALLOW_UNSIGNED=1
      shift
      ;;
    -h | --help)
      sed -n '2,14p' "$0"
      exit 0
      ;;
    *)
      ARTIFACT_DIR="$1"
      shift
      ;;
  esac
done

ARTIFACT_DIR="${ARTIFACT_DIR:-dist}"
FAILURES=0

pass() { printf '  [PASS] %s\n' "$1"; }
fail() { printf '  [FAIL] %s\n' "$1"; FAILURES=$((FAILURES + 1)); }
skip() { printf '  [SKIP] %s\n' "$1"; }
warn() { printf '  [WARN] %s\n' "$1"; }

verify_checksums() {
  local dir="$1"

  # A published release carries one combined `SHA256SUMS.txt`. A per-platform workflow artifact
  # legitimately carries `SHA256SUMS-<platform>.txt` instead — that is the only case during a dry
  # run, where the `publish` job never executes. Accept either, so a missing combined file is not
  # reported as an integrity failure.
  local manifests=()
  if [ -f "$dir/SHA256SUMS.txt" ]; then
    manifests=("$dir/SHA256SUMS.txt")
  else
    local candidate
    for candidate in "$dir"/SHA256SUMS-*.txt; do
      [ -f "$candidate" ] && manifests+=("$candidate")
    done
  fi

  if [ "${#manifests[@]}" -eq 0 ]; then
    fail "no SHA256SUMS.txt or SHA256SUMS-*.txt found"
    return
  fi

  local checker
  if command -v sha256sum >/dev/null 2>&1; then
    checker=(sha256sum -c --ignore-missing)
  elif command -v shasum >/dev/null 2>&1; then
    checker=(shasum -a 256 -c --ignore-missing)
  else
    fail "neither sha256sum nor shasum is installed"
    return
  fi

  local manifest name out matched
  for manifest in "${manifests[@]}"; do
    name="$(basename "$manifest")"
    if out=$(cd "$dir" && "${checker[@]}" "$name" 2>&1); then
      matched=$(printf '%s\n' "$out" | grep -c ': OK$' || true)
      if [ "$matched" -gt 0 ]; then
        pass "$name verified ($matched artifact(s))"
      else
        fail "$name matched 0 local artifacts"
      fi
    else
      fail "$name mismatch: $(printf '%s' "$out" | head -n 3)"
    fi
  done
}

echo "=== Sec-Kit release checklist ==="
echo "artifact dir:   $ARTIFACT_DIR"
echo "allow unsigned: $ALLOW_UNSIGNED"
echo

echo "-- checksums --"
verify_checksums "$ARTIFACT_DIR"

case "$(uname -s)" in
  Darwin)
    echo
    echo "-- macOS signing --"
    # Releases ship one .dmg per architecture alongside the older universal build. Prefer the
    # native-architecture image, then a universal one, so the check never silently inspects the
    # other arch's bundle.
    case "$(uname -m)" in
      arm64 | aarch64) DMG_ARCH='arm64' ;;
      *) DMG_ARCH='x64' ;;
    esac
    DMG=''
    for pattern in "*-darwin-${DMG_ARCH}*.dmg" '*-darwin-universal*.dmg' '*.dmg'; do
      DMG=$(find "$ARTIFACT_DIR" -maxdepth 1 -name "$pattern" | LC_ALL=C sort | head -1)
      [ -n "$DMG" ] && break
    done
    if [ -z "$DMG" ]; then
      fail "no .dmg found"
    elif [ "$ALLOW_UNSIGNED" -eq 1 ] && [[ "$(basename "$DMG")" == *-unsigned* ]]; then
      warn "unsigned pre-release DMG allowed: $(basename "$DMG")"
    else
      codesign --verify --strict --verbose=2 "$DMG" >/dev/null 2>&1 \
        && pass "codesign verifies $(basename "$DMG")" || fail "codesign failed for $(basename "$DMG")"
      spctl --assess --type open --context context:primary-signature "$DMG" >/dev/null 2>&1 \
        && pass "Gatekeeper accepts $(basename "$DMG")" || fail "Gatekeeper rejected $(basename "$DMG")"
      xcrun stapler validate "$DMG" >/dev/null 2>&1 \
        && pass "notarization ticket stapled" || fail "notarization ticket missing"
    fi
    ;;

  Linux)
    echo
    echo "-- Linux provenance --"
    if command -v cosign >/dev/null 2>&1; then
      SIGNED=0
      for bundle in "$ARTIFACT_DIR"/*.sigstore.json; do
        [ -e "$bundle" ] || continue
        artifact="${bundle%.sigstore.json}"
        [ -f "$artifact" ] || continue
        if cosign verify-blob \
          --bundle "$bundle" \
          --certificate-identity-regexp "https://github.com/.*" \
          --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
          "$artifact" >/dev/null 2>&1; then
          pass "cosign verifies $(basename "$artifact")"
          SIGNED=$((SIGNED + 1))
        else
          fail "cosign verification failed for $(basename "$artifact")"
        fi
      done
      [ "$SIGNED" -gt 0 ] || fail "no matching sigstore bundles verified"
    else
      skip "cosign not installed"
    fi
    ;;

  MINGW* | MSYS* | CYGWIN*)
    echo
    echo "-- Windows signing --"
    if [ "$ALLOW_UNSIGNED" -eq 1 ]; then
      warn "unsigned pre-release Windows installers allowed"
    elif command -v powershell >/dev/null 2>&1; then
      powershell -NoProfile -Command "
        \$bad = 0
        Get-ChildItem -Path '$ARTIFACT_DIR' -Include *.msi,*.exe -Recurse | ForEach-Object {
          \$r = Get-AuthenticodeSignature \$_.FullName
          if (\$r.Status -ne 'Valid') { Write-Host \"[FAIL] \$(\$_.Name): \$(\$r.Status)\"; \$bad = 1 }
          else { Write-Host \"[PASS] \$(\$_.Name) signature valid\" }
        }
        exit \$bad
      " && pass "Authenticode signatures valid" || fail "Authenticode verification failed"
    else
      skip "powershell not available"
    fi
    ;;

  *)
    skip "unknown platform $(uname -s)"
    ;;
esac

echo
echo "-- .mcpb bundle --"
case "$(uname -s)" in
  Darwin) MCPB_PAT='*darwin*.mcpb' ;;
  Linux)
    case "$(uname -m)" in
      aarch64 | arm64) MCPB_PAT='*linux-arm64*.mcpb' ;;
      *) MCPB_PAT='*linux-x64*.mcpb' ;;
    esac
    ;;
  MINGW* | MSYS* | CYGWIN*) MCPB_PAT='*windows*.mcpb' ;;
  *) MCPB_PAT='*.mcpb' ;;
esac
MCPB=$(find "$ARTIFACT_DIR" -maxdepth 1 -name "$MCPB_PAT" | head -1)
[ -n "$MCPB" ] || MCPB=$(find "$ARTIFACT_DIR" -maxdepth 1 -name '*.mcpb' | head -1)
if [ -n "$MCPB" ]; then
  if command -v python3 >/dev/null 2>&1; then
    if python3 - "$MCPB" <<'PY'
import json, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as zf:
    names = zf.namelist()
    assert "manifest.json" in names, f"missing manifest.json: {names}"
    data = json.loads(zf.read("manifest.json"))
    assert data.get("manifest_version") == "0.3"
    ep = data["server"]["entry_point"]
    assert ep in names, f"entry_point {ep} not in archive {names}"
    assert data["server"]["mcp_config"]["args"] == ["mcp", "serve"]
PY
    then
      pass ".mcpb manifest and binary layout valid ($(basename "$MCPB"))"
    else
      fail ".mcpb validation failed for $(basename "$MCPB")"
    fi
  else
    skip "python3 not installed; skipping .mcpb inspection"
  fi
else
  skip "no .mcpb bundle in $ARTIFACT_DIR"
fi

echo
echo "-- functional smoke (offline) --"
SMOKE_TMP="$(mktemp -d)"
trap 'rm -rf "$SMOKE_TMP"' EXIT

CLI_BIN=""
if command -v sec-kit >/dev/null 2>&1; then
  CLI_BIN="$(command -v sec-kit)"
else
  case "$(uname -s)" in
    Darwin) CLI_PAT='*darwin*cli*.tar.gz' ;;
    Linux)
      case "$(uname -m)" in
        aarch64 | arm64) CLI_PAT='*linux-arm64*cli*.tar.gz' ;;
        *) CLI_PAT='*linux-x64*cli*.tar.gz' ;;
      esac
      ;;
    *) CLI_PAT='*cli*.tar.gz' ;;
  esac
  CLI_TAR=$(find "$ARTIFACT_DIR" -maxdepth 1 -name "$CLI_PAT" | head -1)
  [ -n "$CLI_TAR" ] || CLI_TAR=$(find "$ARTIFACT_DIR" -maxdepth 1 -name '*cli*.tar.gz' | head -1)
  if [ -n "$CLI_TAR" ]; then
    tar -xzf "$CLI_TAR" -C "$SMOKE_TMP"
    if [ -x "$SMOKE_TMP/sec-kit" ]; then
      CLI_BIN="$SMOKE_TMP/sec-kit"
    elif [ -x "$SMOKE_TMP/sec-kit-universal" ]; then
      CLI_BIN="$SMOKE_TMP/sec-kit-universal"
    fi
  fi
fi

if [ -n "$CLI_BIN" ]; then
  if "$CLI_BIN" --version >/dev/null 2>&1; then
    pass "CLI runs: $("$CLI_BIN" --version)"
  else
    fail "CLI --version failed"
  fi

  if "$CLI_BIN" scan --profile family --offline --format json >"$SMOKE_TMP/family.json" 2>"$SMOKE_TMP/family.err"; then
    pass "offline family scan exited 0"
  else
    if grep -q '"schema_version"' "$SMOKE_TMP/family.json" 2>/dev/null; then
      pass "offline family scan produced a valid report (findings present)"
    else
      fail "offline family scan produced no report"
    fi
  fi

  if grep -qiE 'sk-[a-zA-Z0-9]{20,}|/Users/[^<]|ghp_[a-zA-Z0-9]{20,}' "$SMOKE_TMP/family.json" 2>/dev/null; then
    fail "report contains unredacted secret or username"
  else
    pass "report passes redaction check"
  fi

  if "$CLI_BIN" report --input "$SMOKE_TMP/family.json" --format pdf --out "$SMOKE_TMP/blueprint.pdf" >/dev/null 2>&1 \
    && head -c 5 "$SMOKE_TMP/blueprint.pdf" | grep -q '%PDF-'; then
    pass "offline PDF export succeeded ($(wc -c < "$SMOKE_TMP/blueprint.pdf" | tr -d ' ') bytes)"
  else
    fail "offline PDF export failed"
  fi
else
  skip "sec-kit CLI not on PATH and no CLI tarball found in $ARTIFACT_DIR"
fi

echo
if [ "$FAILURES" -eq 0 ]; then
  echo "RELEASE CHECKLIST: PASS"
  exit 0
fi
echo "RELEASE CHECKLIST: FAIL ($FAILURES issue(s))"
exit 1
