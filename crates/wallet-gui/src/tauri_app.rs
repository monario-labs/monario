//! Tauri command boundary for Monario's Svelte desktop interface.
use crate::{backend, state};
use serde::Serialize;
use std::sync::Mutex;
use tauri::State;
use zeroize::Zeroizing;

#[derive(Default)]
struct DesktopState {
    persisted: Mutex<state::PersistedState>,
    password: Mutex<Option<Zeroizing<String>>>,
}

impl DesktopState {
    fn load() -> Self {
        Self {
            persisted: Mutex::new(state::PersistedState::load()),
            password: Mutex::new(None),
        }
    }
}

/// Public display state. Secret wallet data is never sent to the webview.
#[derive(Clone, Debug, Serialize)]
pub struct UiSnapshot {
    version: &'static str,
    network: String,
    wallet_name: Option<String>,
    locked: bool,
    appearance: state::Appearance,
    node_running: Option<bool>,
}

fn snapshot(state: &DesktopState) -> Result<UiSnapshot, String> {
    let persisted = state
        .persisted
        .lock()
        .map_err(|_| "wallet settings are temporarily unavailable")?;
    let unlocked = state
        .password
        .lock()
        .map_err(|_| "wallet lock state is temporarily unavailable")?
        .is_some();
    Ok(UiSnapshot {
        version: crate::app::APP_VERSION,
        network: persisted.network().label().to_owned(),
        wallet_name: persisted.wallet.as_ref().map(|wallet| wallet.name.clone()),
        locked: !unlocked,
        appearance: persisted.appearance,
        node_running: None,
    })
}

#[tauri::command]
fn desktop_snapshot(state: State<'_, DesktopState>) -> Result<UiSnapshot, String> {
    snapshot(&state)
}

#[tauri::command]
async fn unlock_wallet(
    state: State<'_, DesktopState>,
    password: String,
) -> Result<UiSnapshot, String> {
    if !(12..=1024).contains(&password.len()) {
        return Err("Wallet passwords must be 12 to 1024 bytes.".into());
    }
    let (wallet, secret) = {
        let persisted = state
            .persisted
            .lock()
            .map_err(|_| "wallet settings are temporarily unavailable")?;
        let wallet = persisted
            .wallet
            .clone()
            .ok_or("Choose a wallet before unlocking.")?;
        (wallet, Zeroizing::new(password))
    };
    let command_secret = secret.clone();
    let receipt = tauri::async_runtime::spawn_blocking(move || {
        let spec = backend::wallet_info(&wallet, &command_secret).map_err(|error| error.to_string())?;
        backend::run_json(&spec).map_err(|error| error.to_string())
    })
    .await
    .map_err(|_| "Wallet unlock worker failed.")??;
    let (wallet_id, revision) =
        backend::checkpoint_of(&receipt).ok_or("Wallet returned an invalid unlock receipt.")?;
    let mut persisted = state
        .persisted
        .lock()
        .map_err(|_| "wallet settings are temporarily unavailable")?;
    let wallet = persisted
        .wallet
        .as_mut()
        .ok_or("Choose a wallet before unlocking.")?;
    if wallet.wallet_id != wallet_id
        || revision < wallet.revision
        || receipt.get("network").and_then(serde_json::Value::as_str)
            != Some(wallet.network.as_str())
    {
        return Err("Wallet returned an unlock receipt for a different wallet.".into());
    }
    wallet.revision = revision;
    persisted.save()?;
    *state
        .password
        .lock()
        .map_err(|_| "wallet lock state is temporarily unavailable")? = Some(secret);
    drop(persisted);
    snapshot(&state)
}

#[tauri::command]
fn lock_wallet(state: State<'_, DesktopState>) -> Result<UiSnapshot, String> {
    *state
        .password
        .lock()
        .map_err(|_| "wallet lock state is temporarily unavailable")? = None;
    snapshot(&state)
}

#[tauri::command]
fn set_appearance(
    state: State<'_, DesktopState>,
    appearance: String,
) -> Result<UiSnapshot, String> {
    let appearance = match appearance.as_str() {
        "system" => state::Appearance::System,
        "light" => state::Appearance::Light,
        "dark" => state::Appearance::Dark,
        _ => return Err("Choose System, Light, or Dark appearance.".into()),
    };
    let mut persisted = state
        .persisted
        .lock()
        .map_err(|_| "wallet settings are temporarily unavailable")?;
    persisted.appearance = appearance;
    persisted.save()?;
    drop(persisted);
    snapshot(&state)
}

/// Start the Svelte/Tauri desktop interface.
pub fn run() -> tauri::Result<()> {
    tauri::Builder::default()
        .manage(DesktopState::load())
        .invoke_handler(tauri::generate_handler![
            desktop_snapshot,
            unlock_wallet,
            lock_wallet,
            set_appearance
        ])
        .run(tauri::generate_context!())
}
