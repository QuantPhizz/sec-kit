//! Sec-Kit desktop entrypoint (Spec 05).
//!
//! Zero sidecar runtime: the six `sec-kit-*` library crates are linked directly
//! into this binary. There is no Node, Python, or headless-browser process.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    sec_kit_desktop_lib::run();
}
