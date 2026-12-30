#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![forbid(unsafe_code)]

fn main() -> tauri::Result<()> {
    monario_wallet_gui::tauri_app::run()
}
