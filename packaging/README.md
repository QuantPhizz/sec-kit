# Sec-Kit Tier 1B Package Distribution (`brew` & `winget`)

Every GitHub Release automatically runs `scripts/generate_package_manifests.py`
against the verified `SHA256SUMS.txt` and attaches `sec-kit-package-manifests.tar.gz`
containing ready-to-publish Homebrew and WinGet manifests.

## Layout

Homebrew and WinGet manifests are generated per release into
`sec-kit-package-manifests.tar.gz` by `scripts/generate_package_manifests.py`
rather than committed stale in git:

- `homebrew/Formula/sec-kit.rb` — Homebrew Formula for the `sec-kit` CLI
  (macOS arm64/x64 + Linux x64/arm64).
- `homebrew/Casks/sec-kit.rb` — Homebrew Cask for `Sec-Kit.app`
  (macOS arm64/x64 `.dmg`).
- `winget/manifests/q/QuantPhizz/SecKit/<version>/` — WinGet 1.6.0
  multi-file manifest for the Windows desktop installer (`.msi` + NSIS `.exe`).
- `winget/manifests/q/QuantPhizz/SecKit/CLI/<version>/` — WinGet 1.6.0
  multi-file portable manifest for the Windows CLI (`sec-kit.exe`).

## Regenerating Locally for a Release Tag

```bash
python3 scripts/generate_package_manifests.py \
  --version 0.8.0-rc.6 \
  --tag v0.8.0-rc.6 \
  --repo QuantPhizz/sec-kit \
  --checksums /path/to/SHA256SUMS.txt \
  --out-dir /tmp/sec-kit-manifests
```

Client forks with BYO signing simply pass `--repo <org>/<repo>` (and optional
`--publisher <PublisherName>`); `.github/workflows/release.yml` uses
`${{ github.repository }}` automatically.

## Publishing

### Homebrew Tap (`homebrew-tap`)

Copy `packaging/homebrew/Formula/sec-kit.rb` and `packaging/homebrew/Casks/sec-kit.rb`
into your tap repository (e.g. `QuantPhizz/homebrew-tap`), then install via:

```bash
brew tap QuantPhizz/tap
brew install sec-kit           # CLI
brew install --cask sec-kit    # Desktop App
```

### WinGet (`microsoft/winget-pkgs`)

Validate on Windows before opening a PR to `microsoft/winget-pkgs`:

```powershell
winget validate --manifest packaging\winget\manifests\q\QuantPhizz\SecKit\<version>
winget validate --manifest packaging\winget\manifests\q\QuantPhizz\SecKit\CLI\<version>
```
