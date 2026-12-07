#!/usr/bin/env python3
"""Tauri v2 desktop hardening audit for sec-kit (Spec 05).

Single source of truth for the Milestone 3 security invariants. CI calls this
script, and local gate runs call the same script, so the two can never drift.

Checks
------
1. `app.withGlobalTauri` is explicitly `false`.
2. CSP contains no `unsafe-inline`, no `unsafe-eval`, no remote origins.
3. CSP sets `connect-src 'none'`, `object-src 'none'`, `frame-ancestors 'none'`.
4. No sidecar runtime: no `externalBin`, no `shell`/`fs` plugin, no Node/Python
   entry point referenced from the bundle.
5. Capabilities grant only `dialog:allow-open` + `dialog:allow-save` (plus core defaults),
   never `fs:*`, `shell:*`, or `http:*`.
6. Exactly nine audited IPC commands are registered, and they match the spec allowlist.
7. `assetProtocol` is disabled.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_TAURI = ROOT / "apps" / "desktop-tauri" / "src-tauri"
CONF = SRC_TAURI / "tauri.conf.json"
CAPABILITIES = SRC_TAURI / "capabilities"
COMMANDS_RS = SRC_TAURI / "src" / "commands.rs"
FRONTEND_SRC = ROOT / "apps" / "desktop-tauri" / "src"
IPC_TS = FRONTEND_SRC / "ipc.ts"

EXPECTED_COMMANDS = {
    "run_scan",
    "preview_remediation",
    "apply_remediation",
    "undo_remediation",
    "export_report",
    "list_snapshots",
    "open_system_setting",
    "get_posture_insights",
    "manage_guard",
}

FORBIDDEN_CSP = ("unsafe-inline", "unsafe-eval", "http://", "https://", "ws://", "wss://")
FORBIDDEN_PLUGIN_PREFIXES = ("fs:", "shell:", "http:", "process:", "upload:", "websocket:")

failures: list[str] = []
notes: list[str] = []


def fail(message: str) -> None:
    failures.append(message)


def load_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        fail(f"missing required file: {path.relative_to(ROOT)}")
        return {}
    except json.JSONDecodeError as error:
        fail(f"invalid JSON in {path.relative_to(ROOT)}: {error}")
        return {}


def check_config() -> None:
    config = load_json(CONF)
    if not config:
        return

    app = config.get("app", {})
    if app.get("withGlobalTauri") is not False:
        fail("app.withGlobalTauri must be explicitly false")

    security = app.get("security", {})
    csp = security.get("csp")
    if not csp:
        fail("app.security.csp must be set")
        return

    lowered = csp.lower()
    for token in FORBIDDEN_CSP:
        if token in lowered:
            fail(f"CSP must not contain {token!r} (got: {csp})")

    for directive in ("connect-src 'none'", "object-src 'none'", "frame-ancestors 'none'"):
        if directive not in lowered:
            fail(f"CSP must declare {directive!r} (got: {csp})")

    if "style-src 'self'" not in lowered:
        fail("CSP must restrict style-src to 'self'")
    if "script-src 'self'" not in lowered:
        fail("CSP must restrict script-src to 'self'")

    asset_protocol = security.get("assetProtocol", {})
    if asset_protocol.get("enable") is not False:
        fail("app.security.assetProtocol.enable must be false")

    # Sidecar / external binary checks.
    bundle = config.get("bundle", {})
    for key in ("externalBin", "resources"):
        if key == "externalBin" and key in bundle:
            fail("bundle.externalBin is forbidden (zero sidecar runtime)")
    if "externalBin" in config:
        fail("top-level externalBin is forbidden (zero sidecar runtime)")

    plugins = config.get("plugins", {})
    for plugin in ("shell", "fs", "http", "process"):
        if plugin in plugins:
            fail(f"plugin {plugin!r} must not be configured")

    text = json.dumps(config).lower()
    for needle in ("node.exe", "python.exe", "sidecar", "chromium", "playwright"):
        if needle in text:
            fail(f"config references a sidecar/runtime marker: {needle!r}")


def check_capabilities() -> None:
    if not CAPABILITIES.is_dir():
        fail("src-tauri/capabilities directory is missing")
        return

    files = sorted(CAPABILITIES.glob("*.json"))
    if not files:
        fail("no capability files found")
        return

    for path in files:
        data = load_json(path)
        permissions = data.get("permissions", [])
        for permission in permissions:
            name = permission if isinstance(permission, str) else json.dumps(permission)
            lowered = name.lower()
            for prefix in FORBIDDEN_PLUGIN_PREFIXES:
                if lowered.startswith(prefix) or f'"{prefix}' in lowered:
                    fail(f"{path.name}: forbidden permission {name!r}")

    # Dialog capability allowlist: exactly open + save, nothing broader such as
    # `dialog:default` or `dialog:allow-ask` (which we never use).
    allowed_dialog = {"dialog:allow-open", "dialog:allow-save"}
    seen_dialog: set[str] = set()
    for path in files:
        data = load_json(path)
        for permission in data.get("permissions", []):
            name = permission if isinstance(permission, str) else json.dumps(permission)
            if not name.lower().startswith("dialog:"):
                continue
            if name not in allowed_dialog:
                fail(f"{path.name}: dialog permission {name!r} is not allowed")
            else:
                seen_dialog.add(name)

    if "dialog:allow-save" not in seen_dialog:
        fail("capabilities must grant dialog:allow-save for report export")
    if "dialog:allow-open" not in seen_dialog:
        fail("capabilities must grant dialog:allow-open for project folder selection")


def check_commands() -> None:
    if not COMMANDS_RS.is_file():
        fail("src-tauri/src/commands.rs is missing")
        return

    source = COMMANDS_RS.read_text(encoding="utf-8")
    registered = set(re.findall(r"#\[tauri::command\]\s*(?:pub\s+)?(?:async\s+)?fn\s+(\w+)", source))

    # Tauri accepts the attribute on its own line; also scan the generated handler list.
    handler = set(re.findall(r"\b(\w+),", source))
    registered |= {name for name in EXPECTED_COMMANDS if name in handler}

    missing = EXPECTED_COMMANDS - registered
    if missing:
        fail(f"missing IPC commands: {sorted(missing)}")

    extra = registered - EXPECTED_COMMANDS
    if extra:
        # Helper functions in the same file are fine; only flag `#[tauri::command]` fns.
        decorated = set(re.findall(r"#\[tauri::command\][\s\S]{0,200}?fn\s+(\w+)", source))
        extra = decorated - EXPECTED_COMMANDS
        if extra:
            fail(f"unexpected IPC commands exposed: {sorted(extra)}")

    for name in EXPECTED_COMMANDS:
        if name not in source:
            fail(f"commands.rs does not define {name}")

    # Spec 06 §2.4 & Wave 5C: open_system_setting and manage_guard must accept
    # only closed enum request structs, never raw String URLs or shell commands.
    if not re.search(
        r"pub\s+async\s+fn\s+open_system_setting\s*\(\s*request:\s*OpenSystemSettingRequest\s*,?\s*\)",
        source,
    ):
        fail("open_system_setting must accept only the closed OpenSystemSettingRequest struct")
    if not re.search(
        r"pub\s+async\s+fn\s+manage_guard\s*\(\s*request:\s*ManageGuardRequest\s*,?\s*\)",
        source,
    ):
        fail("manage_guard must accept only the closed ManageGuardRequest struct")


def check_no_sidecar_binaries() -> None:
    bundle_dir = SRC_TAURI / "binaries"
    if bundle_dir.exists():
        entries = [p for p in bundle_dir.iterdir() if p.is_file()]
        if entries:
            fail(f"sidecar binaries present in {bundle_dir.relative_to(ROOT)}: {[p.name for p in entries]}")

    pkg = ROOT / "apps" / "desktop-tauri" / "package.json"
    if pkg.is_file():
        data = load_json(pkg)
        deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
        for banned in ("electron", "puppeteer", "playwright"):
            if any(banned in name for name in deps):
                fail(f"frontend must not depend on {banned!r}")


def check_frontend_csp_compliance() -> None:
    """The strict CSP is only real if the frontend never needs an exemption."""
    if not FRONTEND_SRC.is_dir():
        fail("frontend src directory is missing")
        return

    sources = sorted(FRONTEND_SRC.rglob("*.tsx")) + sorted(FRONTEND_SRC.rglob("*.ts"))
    if not sources:
        fail("no frontend sources found")
        return

    for path in sources:
        text = path.read_text(encoding="utf-8")
        rel = path.relative_to(ROOT)

        if "style={{" in text or "style={" in text:
            fail(f"{rel}: inline styles are forbidden (CSP has no unsafe-inline)")

        for api in ("fetch(", "XMLHttpRequest", "new WebSocket", "EventSource(", "navigator.sendBeacon"):
            if api in text:
                fail(f"{rel}: network API {api!r} is forbidden (connect-src 'none')")

        if "dangerouslySetInnerHTML" in text:
            fail(f"{rel}: dangerouslySetInnerHTML is forbidden")

        if "__TAURI__" in text:
            fail(f"{rel}: window.__TAURI__ must not be used (withGlobalTauri is false)")

    if not IPC_TS.is_file():
        fail("src/ipc.ts is missing")
        return

    ipc_source = IPC_TS.read_text(encoding="utf-8")
    invoked = set(re.findall(r'invoke<[^>]*>\(\s*"([a-z_]+)"', ipc_source))
    if invoked != EXPECTED_COMMANDS:
        fail(
            f"frontend IPC surface mismatch: expected {sorted(EXPECTED_COMMANDS)}, got {sorted(invoked)}"
        )


def main() -> int:
    check_config()
    check_capabilities()
    check_commands()
    check_no_sidecar_binaries()
    check_frontend_csp_compliance()

    notes.append(f"checked {CONF.relative_to(ROOT)}")
    notes.append(f"checked {len(list(CAPABILITIES.glob('*.json')))} capability file(s)")
    notes.append(f"verified IPC surface: {sorted(EXPECTED_COMMANDS)}")
    notes.append("verified frontend: no inline styles, no network APIs, no __TAURI__")

    for note in notes:
        print(f"  · {note}")

    if failures:
        print("\nTAURI HARDENING AUDIT: FAIL", file=sys.stderr)
        for failure in failures:
            print(f"  ✗ {failure}", file=sys.stderr)
        return 1

    print("\nTAURI HARDENING AUDIT: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
