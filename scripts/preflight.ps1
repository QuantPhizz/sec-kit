$ErrorActionPreference = "Stop"
Write-Host "=== sec-kit Local Agent Preflight Check ===" -ForegroundColor Cyan
$fail = $false

foreach ($cmd in @("git", "rustc", "cargo", "cmake")) {
    if (Get-Command $cmd -ErrorAction SilentlyContinue) {
        Write-Host "[OK]   $cmd found" -ForegroundColor Green
    } else {
        Write-Host "[MISS] $cmd not found (cmake is required by aws-lc-rs)" -ForegroundColor Red
        $fail = $true
    }
}

if (Get-Command rustc -ErrorAction SilentlyContinue) {
    $verStr = (rustc --version).Split(" ")[1]
    $parts = $verStr.Split(".")
    if ([int]$parts[0] -gt 1 -or ([int]$parts[0] -eq 1 -and [int]$parts[1] -ge 88)) {
        Write-Host "[OK]   rustc $verStr (>= 1.88 required)" -ForegroundColor Green
    } else {
        Write-Host "[FAIL] rustc $verStr is below MSRV 1.88 (run: rustup update stable)" -ForegroundColor Red
        $fail = $true
    }
}

if (Get-Command node -ErrorAction SilentlyContinue) {
    Write-Host "[OK]   node $(node --version) (Milestone 3 Tauri)" -ForegroundColor Green
} else {
    Write-Host "[WARN] node not found (only needed for Milestone 3 Tauri frontend)" -ForegroundColor Yellow
}

Write-Host "`nChecking core repository & CI files:"
foreach ($h in @("Cargo.toml", "README.md", "SECURITY.md", ".github\workflows\ci.yml", ".github\workflows\release.yml", "scripts\tauri_hardening_audit.py")) {
    if ((Test-Path $h) -and ((Get-Item $h).Length -gt 0)) {
        Write-Host "[OK]   $h" -ForegroundColor Green
    } else {
        Write-Host "[MISS] $h" -ForegroundColor Red
        $fail = $true
    }
}

$specs = @(
    "01_master_architecture_and_roadmap.md",
    "02_milestone1_core_net_os_repo_spec.md",
    "03_milestone1_mcp_server_and_mcpb_spec.md",
    "04_milestone2_cross_os_remediate_and_pdf_spec.md",
    "05_milestone3_tauri_desktop_and_signing_spec.md",
    "06_milestone5_solutions_and_privacy_spec.md",
    "07_milestone6_policy_mcp_supplychain_drift_spec.md",
    "08_milestone7_fleet_mcp_iac_sbom_e2e_spec.md"
)

Write-Host "`nChecking specification files in docs/specs/:"
foreach ($s in $specs) {
    $p = Join-Path "docs/specs" $s
    if ((Test-Path $p) -and ((Get-Item $p).Length -gt 0)) {
        Write-Host "[OK]   $p" -ForegroundColor Green
    } else {
        Write-Host "[MISS] $p" -ForegroundColor Red
        $fail = $true
    }
}

if (-not $fail) {
    Write-Host "`nREADY: All prerequisites, CI workflows, and specs are in place." -ForegroundColor Green
} else {
    Write-Host "`nACTION NEEDED: Fix the [MISS]/[FAIL] items above." -ForegroundColor Red
    exit 1
}
