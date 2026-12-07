# `sec-kit` GA Signing & Release Readiness Checklist

Use this checklist when promoting a verified release candidate (`vX.Y.Z-rc.N`) to a commercially signed, notarized GA release (`vX.Y.Z`).

## 1. Repository Visibility & CI Quota
- [ ] Confirm `QuantPhizz/sec-kit` visibility is **Public** (unlocks free macOS/Windows/Linux Actions minutes, SLSA Level 2 provenance attestations, and unauthenticated `brew` / `winget` downloads) — OR confirm Actions billing limit covers full cross-OS matrix builds.
- [ ] Decide whether to keep or archive internal agent harness docs (`AGENTS.md`, `AGENT_HANDOFF.md`, `BUILD_STATUS.md`, `CLAUDE.md`, `PROMPTS.md`) before flipping Public (if removed, update `scripts/preflight.sh` and `scripts/preflight.ps1` accordingly).

## 2. Commercial Signing Secrets (GitHub Actions → Settings → Secrets)
Per `.github/workflows/release.yml`, stable `vX.Y.Z` tags enforce `allow_unsigned=false` and require:

### macOS (Apple Developer ID + Notarization)
- [ ] `APPLE_CERTIFICATE` (base64 `.p12` Developer ID Application certificate)
- [ ] `APPLE_CERTIFICATE_PASSWORD`
- [ ] `KEYCHAIN_PASSWORD` (ephemeral CI keychain password used by `security create-keychain`)
- [ ] `APPLE_SIGNING_IDENTITY` (`Developer ID Application: <Org> (<TEAMID>)`)
- [ ] `APPLE_ID` / `APPLE_PASSWORD` (app-specific password) / `APPLE_TEAM_ID`

### Windows (Azure Trusted Signing)
- [ ] `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`
- [ ] `AZURE_CODE_SIGNING_ENDPOINT`, `AZURE_CODE_SIGNING_ACCOUNT`, `AZURE_CERT_PROFILE`

### Linux (Keyless Sigstore Cosign)
- [x] Keyless Sigstore OIDC signing via `id-token: write` is already wired in `.github/workflows/release.yml` (no static private key required).

## 3. Clean-VM Multi-OS Verification (`packaging/qa-matrix.md`)
Run `scripts/release_checklist.sh` (without `--allow-unsigned` for GA) on zero-toolchain VMs:
- [ ] **macOS (Apple Silicon & Intel):** `.dmg` mounts cleanly, `spctl --assess --type execute /Applications/Sec-Kit.app` passes with zero Gatekeeper warnings, CLI & `.mcpb` verified against `SHA256SUMS.txt`.
- [ ] **Windows 11 x64:** `.msi` and `-setup.exe` pass SmartScreen with verified publisher, `sec-kit.exe scan --offline` and Credential Manager `sec-kit run` round-trip cleanly.
- [ ] **Ubuntu 24.04 (Wayland) & Fedora 41 (SELinux):** `.deb` / `.rpm` / `.AppImage` launch cleanly, Cosign bundle verification passes (`cosign verify-blob`), offline PDF export verified.

## 4. Cut & Publish
1. Confirm `Cargo.toml` workspace version, `apps/desktop-tauri/package.json`, `apps/desktop-tauri/src-tauri/tauri.conf.json`, and `packs/mcpb/manifest.json` match the target version.
2. Run local gates: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --no-fail-fast`, `python3 scripts/tauri_hardening_audit.py`, and `npm run build` in `apps/desktop-tauri`.
3. Push annotated tag `git tag -a vX.Y.Z -m "sec-kit vX.Y.Z" && git push origin main vX.Y.Z`.
4. Verify the Actions Release workflow creates the **draft** release (`draft: true` safety gate in `.github/workflows/release.yml`), download and run `scripts/release_checklist.sh` (without `--allow-unsigned`) against the signed artifacts, then publish: `gh release edit vX.Y.Z --draft=false`.
5. Publish generated `packaging/homebrew` tap & `packaging/winget` PR from `sec-kit-package-manifests.tar.gz`.
