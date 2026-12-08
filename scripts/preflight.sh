#!/usr/bin/env bash
set -euo pipefail

echo "=== sec-kit Local Agent Preflight Check ==="
FAIL=0

check_cmd() {
  if command -v "$1" >/dev/null 2>&1; then
    echo "[OK]   $1 -> $(command -v "$1")"
  else
    echo "[MISS] $1 not found ($2)"
    FAIL=1
  fi
}

check_cmd git "required"
check_cmd rustc "required (MSRV 1.88+)"
check_cmd cargo "required"
check_cmd cmake "required by aws-lc-rs (macOS: brew install cmake)"

if command -v rustc >/dev/null 2>&1; then
  RUST_VER="$(rustc --version | awk '{print $2}')"
  MAJOR="$(echo "$RUST_VER" | cut -d. -f1)"
  MINOR="$(echo "$RUST_VER" | cut -d. -f2)"
  if [ "$MAJOR" -gt 1 ] || { [ "$MAJOR" -eq 1 ] && [ "$MINOR" -ge 88 ]; }; then
    echo "[OK]   rustc version $RUST_VER (>= 1.88 required)"
  else
    echo "[FAIL] rustc version $RUST_VER is below MSRV 1.88 (run: rustup update stable)"
    FAIL=1
  fi
fi

if command -v node >/dev/null 2>&1; then
  echo "[OK]   node -> $(node --version) (Milestone 3 Tauri)"
else
  echo "[WARN] node not found (only needed for Milestone 3 Tauri frontend)"
fi

echo ""
echo "Checking core repository & CI files:"
for h in "Cargo.toml" "README.md" "SECURITY.md" ".github/workflows/ci.yml" ".github/workflows/release.yml" "scripts/tauri_hardening_audit.py"; do
  if [ -s "$h" ]; then
    echo "[OK]   $h"
  else
    echo "[MISS] $h"
    FAIL=1
  fi
done

echo ""
echo "Checking specification files in docs/specs/:"
SPECS=(
  "01_master_architecture_and_roadmap.md"
  "02_milestone1_core_net_os_repo_spec.md"
  "03_milestone1_mcp_server_and_mcpb_spec.md"
  "04_milestone2_cross_os_remediate_and_pdf_spec.md"
  "05_milestone3_tauri_desktop_and_signing_spec.md"
  "06_milestone5_solutions_and_privacy_spec.md"
  "07_milestone6_policy_mcp_supplychain_drift_spec.md"
  "08_milestone7_fleet_mcp_iac_sbom_e2e_spec.md"
)

for f in "${SPECS[@]}"; do
  if [ -s "docs/specs/$f" ]; then
    echo "[OK]   docs/specs/$f"
  else
    echo "[MISS] docs/specs/$f"
    FAIL=1
  fi
done

echo ""
if [ "$FAIL" -eq 0 ]; then
  echo "READY: All prerequisites, CI workflows, and specs are in place."
else
  echo "ACTION NEEDED: Fix the [MISS]/[FAIL] items above."
  exit 1
fi
