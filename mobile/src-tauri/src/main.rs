// Desktop entry, for development: `cargo tauri dev`. The Android entry is `lib.rs` `run`.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    ea3_mobile_lib::run()
}
