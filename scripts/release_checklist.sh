#!/usr/bin/env bash
# Release checklist for Sec-Kit (Spec 05 §6).
#
# Verifies every published artifact for the current platform: signature,
# notarization staple, hashes, and the CLI/desktop smoke path. Intended to run
# on a clean VM immediately after install.
#
# Usage: scripts/release_checklist.sh <artifact-dir>

set -euo pipefail

ARTIFACT_DIR="${1:-dist}"
FAILURES=0

pass() { printf '  [PASS] %s\n' "$1"; }
fail() { printf '  [FAIL] %s\n' "$1"; FAILURES=$((FAILURES + 1)); }
skip() { printf '  [SKIP] %s\n' "$1"; }

require() {
  command -v "$1" >/dev/null 2>&1 && pass "$1 available" || fail "$1 missing"
}

echo "=== Sec-Kit release checklist ==="
echo "artifact dir: $ARTIFACT_DIR"
echo

echo "-- toolchain --"
require shasum
require cargo

echo
echo "-- checksums --"
if [ -f "$ARTIFACT_DIR/SHA256SUMS.txt" ]; then
  if (cd "$ARTIFACT_DIR" && shasum -a 256 -c SHA256SUMS.txt >/dev/null 2>&1); then
    pass "SHA256SUMS.txt verifies"
  else
    fail "SHA256SUMS.txt does not match artifacts"
  fi
else
  fail "SHA256SUMS.txt missing"
fi

case "$(uname -s)" in
  Darwin)
    echo
    echo "-- macOS signing --"
    DMG=$(find "$ARTIFACT_DIR" -maxdepth 1 -name '*.dmg' | head -1)
    if [ -z "$DMG" ]; then
      fail "no .dmg found"
    else
      codesign --verify --strict --verbose=2 "$DMG" >/dev/null 2>&1 \
        && pass "codesign verifies $DMG" || fail "codesign failed for $DMG"
      spctl --assess --type open --context context:primary-signature "$DMG" >/dev/null 2>&1 \
        && pass "Gatekeeper accepts $DMG" || fail "Gatekeeper rejected $DMG"
      xcrun stapler validate "$DMG" >/dev/null 2>&1 \
        && pass "notarization ticket stapled" || fail "notarization ticket missing"
    fi
    CLI=$(find "$ARTIFACT_DIR" -maxdepth 1 -name '*cli*.tar.gz' | head -1)
    if [ -n "$CLI" ]; then
      codesign --verify --strict "$CLI" >/dev/null 2>&1 \
        && pass "CLI archive signed" || skip "CLI archive is unsigned (tarball)"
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
      [ "$SIGNED" -gt 0 ] || fail "no sigstore bundles found"
    else
      skip "cosign not installed"
    fi
    ;;

  MINGW* | MSYS* | CYGWIN*)
    echo
    echo "-- Windows signing --"
    if command -v powershell >/dev/null 2>&1; then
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
echo "-- functional smoke (offline) --"
if command -v sec-kit >/dev/null 2>&1; then
  if sec-kit scan --profile family --offline --format json >/tmp/sec-kit-smoke.json 2>/tmp/sec-kit-smoke.err; then
    pass "offline family scan exits 0"
  else
    # Exit 1 means high/critical findings, which is a valid outcome.
    if grep -q '"schema_version"' /tmp/sec-kit-smoke.json 2>/dev/null; then
      pass "offline family scan produced a report"
    else
      fail "offline family scan produced no report"
    fi
  fi
  if grep -qiE 'sk-[a-zA-Z0-9]{20,}|/Users/[^<]|ghp_[a-zA-Z0-9]{20,}' /tmp/sec-kit-smoke.json 2>/dev/null; then
    fail "report contains unredacted secret or username"
  else
    pass "report is redacted"
  fi
else
  skip "sec-kit not on PATH"
fi

echo
if [ "$FAILURES" -eq 0 ]; then
  echo "RELEASE CHECKLIST: PASS"
  exit 0
fi
echo "RELEASE CHECKLIST: FAIL ($FAILURES issue(s))"
exit 1
