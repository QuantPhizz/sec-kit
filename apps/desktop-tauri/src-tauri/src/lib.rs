//! Library surface for the Sec-Kit desktop app.
//!
//! `ipc` holds all command behaviour (plain Rust, unit-tested); `commands` is the
//! thin `#[tauri::command]` layer. Keeping them separate means the redaction and
//! guardrail tests run without a windowing system.

pub mod commands;
pub mod ipc;

use tauri::Manager;

/// Build and run the hardened application.
pub fn run() {
    tauri::Builder::default()
        // The only plugin: native Save dialog, scoped to `dialog:allow-save`.
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(commands::handler())
        .setup(|app| {
            // No remote content, no tray, no updater: one hardened window.
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.set_title("Sec-Kit Security Shield");
            }
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("failed to start the Sec-Kit desktop application");
}
