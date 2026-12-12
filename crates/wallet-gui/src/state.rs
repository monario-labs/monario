//! Non-secret GUI state and bounded local file helpers.
//!
//! Only public selectors (paths, wallet/node ids, revisions) are persisted.
//! Passwords never touch disk here. Request and manifest files are created as
//! private regular files under directories the CLI already trusts.
use crate::backend::{ChainSource, Network, NodeRef, PoolMode, WalletRef};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const CONFIG_VERSION: u32 = 1;
const MAX_CONFIG: u64 = 64 * 1024;
const MAX_REQUEST: usize = 1024 * 1024;
const MAX_MANIFEST: usize = 6 * 1024;
const MAX_NODE_MANIFEST: usize = 16 * 1024;
const TESTNET_BOOTSTRAP: &str = include_str!("../../../launch/bootstrap/testnet.json");
const TESTNET_MANIFEST: &str = include_str!("../../../launch/testnet/node.json");
const TESTNET_ROOT: &str = include_str!("../../../launch/testnet/root.json");
pub const TESTNET_PROFILE: &str =
    "b98e1a569780fb47a7ac68e284525da49e13267224eec5029b90a9970d989d18";

/// Read the selected manifest's consensus label so the GUI can route a PQ
/// testnet receive-address request to the matching PQ-enabled wallet CLI.
/// The CLI still validates the complete manifest and profile before issuance.
pub(crate) fn source_uses_pq_testnet(source: &ChainSource) -> Result<bool, String> {
    pq_kind(source).map(|kind| kind.is_some())
}

pub(crate) fn source_is_shielded(source: &ChainSource) -> bool {
    matches!(pq_kind(source), Ok(Some(true)))
}

fn pq_kind(source: &ChainSource) -> Result<Option<bool>, String> {
    source
        .validate_chain()
        .map_err(|_| "the selected chain source is invalid")?;
    let path = Path::new(&source.directory).join(&source.manifest);
    let metadata = std::fs::symlink_metadata(&path)
        .map_err(|_| "the selected chain manifest is unavailable")?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err("the selected chain manifest must be a regular file".into());
    }
    if metadata.len() > MAX_NODE_MANIFEST as u64 {
        return Err("the selected chain manifest is too large".into());
    }
    let mut bytes = Vec::with_capacity(MAX_NODE_MANIFEST + 1);
    use std::io::Read;
    std::fs::File::open(path)
        .and_then(|file| {
            file.take(MAX_NODE_MANIFEST as u64 + 1)
                .read_to_end(&mut bytes)
        })
        .map_err(|_| "the selected chain manifest cannot be read")?;
    if bytes.len() > MAX_NODE_MANIFEST {
        return Err("the selected chain manifest is too large".into());
    }
    let manifest: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| "the selected chain manifest is malformed")?;
    if manifest.get("version").and_then(serde_json::Value::as_u64) != Some(1)
        || manifest
            .get("chain_file")
            .and_then(serde_json::Value::as_str)
            .is_none()
    {
        return Err("the selected chain manifest is malformed".into());
    }
    let chain_file = manifest
        .get("chain_file")
        .and_then(serde_json::Value::as_str)
        .ok_or("the selected chain manifest is malformed")?;
    crate::backend::validate_filename(chain_file)
        .map_err(|_| "the selected chain manifest is malformed")?;
    match manifest.get("consensus") {
        None => Ok(None),
        Some(value) if value.as_str() == Some("v6") => Ok(None),
        Some(value)
            if matches!(
                value.as_str(),
                Some("pq-testnet-transparent-v2" | "pq-testnet-shielded-v5")
            ) =>
        {
            #[cfg(feature = "pq-testnet")]
            {
                let (actual_profile, parsed) = monario_node::cli::manifest::profile(&bytes)
                    .map_err(|_| "the PQ testnet manifest is invalid")?;
                let expected_profile = decode_hex::<32>(&source.profile)
                    .ok_or("the selected chain profile is invalid")?;
                if actual_profile != expected_profile
                    || parsed.consensus.name() != value.as_str().unwrap_or_default()
                {
                    return Err(
                        "the PQ testnet manifest does not match the selected profile".into(),
                    );
                }
                Ok(Some(parsed.consensus.name() == "pq-testnet-shielded-v5"))
            }
            #[cfg(not(feature = "pq-testnet"))]
            {
                Err("this wallet build does not support the PQ testnet profile".into())
            }
        }
        Some(_) => Err("the selected chain consensus is not supported by this wallet".into()),
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Appearance {
    Light,
    Dark,
    #[default]
    #[serde(other)]
    System,
}

impl Appearance {
    pub const ALL: [Self; 3] = [Self::System, Self::Light, Self::Dark];

    pub const fn label(self) -> &'static str {
        match self {
            Self::System => "System",
            Self::Light => "Light",
            Self::Dark => "Dark",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct PersistedState {
    pub version: u32,
    pub appearance: Appearance,
    pub wallet: Option<WalletRef>,
    /// Non-secret selectors for wallets opened on this machine.
    #[serde(default)]
    pub recent_wallets: Vec<WalletRef>,
    /// User labels for issued receive addresses, keyed by full address.
    #[serde(default)]
    pub address_labels: BTreeMap<String, String>,
    pub node: Option<NodeRef>,
    /// Start the ordinary node runtime after wallet unlock when configuration is ready.
    pub node_auto_start: bool,
    pub source: ChainSource,
    /// The chain manifest used by the node runtime (also `source.manifest`).
    pub node_manifest: String,
    pub node_checkpoint: String,
    pub peers_file: String,
    pub status_file: String,
    pub stop_file: String,
    pub inbox: String,
    pub mining_address: String,
    pub mining_workers: u8,
    pub mining_network: Network,
    pub mining_network_enabled: bool,
    pub mining_secure_jit: bool,
    pub mining_pool_mode: PoolMode,
    pub mining_pool_address: String,
    pub mining_pool_port: String,
    /// Remote scan page bootstrap (no wallet or password).
    pub remote_address: String,
    pub remote_token_file: String,
    /// Pinned node scan public key. Empty means plaintext loopback only.
    pub remote_public_key: String,
    pub remote_max_blocks: u32,
    pub send_change_private: bool,
}

impl Default for PersistedState {
    fn default() -> Self {
        Self {
            version: CONFIG_VERSION,
            appearance: Appearance::default(),
            wallet: None,
            recent_wallets: Vec::new(),
            address_labels: BTreeMap::new(),
            node: None,
            node_auto_start: true,
            source: ChainSource::default(),
            node_manifest: "chain.json".into(),
            node_checkpoint: String::new(),
            peers_file: "peers.json".into(),
            status_file: "gui-status.json".into(),
            stop_file: "gui.stop".into(),
            inbox: "wallet".into(),
            mining_address: String::new(),
            mining_workers: 1,
            mining_network: Network::Test,
            mining_network_enabled: false,
            mining_secure_jit: false,
            mining_pool_mode: PoolMode::Solo,
            mining_pool_address: String::new(),
            mining_pool_port: String::new(),
            remote_address: "127.0.0.1:19445".into(),
            remote_token_file: "scan.token".into(),
            remote_public_key: String::new(),
            remote_max_blocks: 1_000,
            send_change_private: false,
        }
    }
}

impl PersistedState {
    pub fn network(&self) -> Network {
        self.wallet
            .as_ref()
            .map_or(self.mining_network, |wallet| wallet.network)
    }

    pub fn switch_network(&self, network: Network) -> Result<Self, String> {
        let path = config_path().ok_or("no configuration directory is available")?;
        self.switch_network_at(&path, network)
    }

    fn switch_network_at(&self, active: &Path, network: Network) -> Result<Self, String> {
        let profile =
            |net: Network| active.with_file_name(format!("wallet-gui-{}.json", net.as_str()));
        if self.network() == network {
            return Ok(self.clone());
        }
        self.save_to(&profile(self.network()))?;
        let saved = Self::load_from(&profile(network));
        let mut next = if saved.network() == network {
            saved
        } else {
            Self::default()
        };
        next.mining_network = network;
        next.appearance = self.appearance;
        next.save_to(active)?;
        Ok(next)
    }

    pub fn load_from(path: &Path) -> Self {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(_) => return Self::default(),
        };
        if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > MAX_CONFIG {
            return Self::default();
        }
        let Ok(bytes) = std::fs::read(path) else {
            return Self::default();
        };
        match serde_json::from_slice::<Self>(&bytes) {
            Ok(mut state) if state.version == CONFIG_VERSION => {
                sanitize(&mut state);
                state
            }
            _ => Self::default(),
        }
    }

    pub fn load() -> Self {
        match config_path() {
            Some(path) => Self::load_from(&path),
            None => Self::default(),
        }
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|_| "cannot encode settings")?;
        if bytes.len() > MAX_CONFIG as usize {
            return Err("settings are too large".into());
        }
        write_private_atomic(path, &bytes)
    }

    pub fn save(&self) -> Result<(), String> {
        let path = config_path().ok_or("no configuration directory is available")?;
        self.save_to(&path)
    }
}

/// Reject values that could escape the documented bounds if the config file was
/// edited by hand. The CLI still revalidates everything; this is defence in depth.
fn sanitize(state: &mut PersistedState) {
    state.version = CONFIG_VERSION;
    let network = state.network();
    if state.mining_network != network {
        state.mining_network = network;
        state.mining_address.clear();
        state.mining_network_enabled = false;
        state.mining_pool_mode = PoolMode::Solo;
        state.mining_pool_address.clear();
        state.mining_pool_port.clear();
    }
    if state.source.external > 10_000 {
        state.source.external = 10_000;
    }
    if state.source.internal > 10_000 {
        state.source.internal = 10_000;
    }
    if state.source.external + state.source.internal == 0 {
        state.source.external = 20;
        state.source.internal = 20;
    }
    if !(1..=10_000_000).contains(&state.source.max_blocks) {
        state.source.max_blocks = 100_000;
    }
    if !(1..=crate::backend::MAX_WORKERS).contains(&state.mining_workers) {
        state.mining_workers = 1;
    }
    if state.mining_pool_address.len() > 255 || state.mining_pool_port.len() > 5 {
        state.mining_pool_address.clear();
        state.mining_pool_port.clear();
    }
    // Older custom profiles stored the hostname and port together. Public
    // endpoint data can carry over; the new credential is supplied per launch.
    if state.mining_pool_port.is_empty()
        && crate::backend::validate_pool_endpoint(&state.mining_pool_address).is_ok()
        && let Some((host, port)) = state.mining_pool_address.rsplit_once(':')
    {
        state.mining_pool_port = port.to_owned();
        state.mining_pool_address = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
    }
    if state.remote_address.len() > 255 {
        state.remote_address = "127.0.0.1:19445".into();
    }
    if state.remote_token_file.len() > 64 {
        state.remote_token_file = "scan.token".into();
    }
    if state.remote_public_key.len() > 64 {
        state.remote_public_key.clear();
    }
    if !(1..=10_000).contains(&state.remote_max_blocks) {
        state.remote_max_blocks = 1_000;
    }
    if state.peers_file.len() > 64 {
        state.peers_file = "peers.json".into();
    }
    if state.status_file.len() > 64 {
        state.status_file = "gui-status.json".into();
    }
    if state.stop_file.len() > 64 {
        state.stop_file = "gui.stop".into();
    }
    state.recent_wallets.retain(|wallet| {
        !wallet.directory.is_empty()
            && wallet.directory.len() <= 4096
            && wallet.name.len() <= 64
            && crate::backend::validate_hex(&wallet.wallet_id, 16, "wallet id").is_ok()
    });
    state.recent_wallets.truncate(12);
    state
        .address_labels
        .retain(|address, label| !address.is_empty() && address.len() <= 160 && label.len() <= 64);
    while state.address_labels.len() > 200 {
        let Some(oldest) = state.address_labels.keys().next().cloned() else {
            break;
        };
        state.address_labels.remove(&oldest);
    }
}

pub fn config_path() -> Option<PathBuf> {
    let root = if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from)
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
    }?;
    Some(root.join("monario").join("wallet-gui.json"))
}

/// Per-user default data directory for the automatically managed Testnet node.
pub fn default_testnet_node_dir() -> Result<PathBuf, String> {
    let root = if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
    } else if cfg!(target_os = "macos") {
        std::env::var_os("HOME").map(|home| PathBuf::from(home).join("Library/Application Support"))
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share"))
            })
    }
    .ok_or("the operating system data directory is unavailable")?;
    Ok(root.join("Monario").join("testnet-node"))
}

/// Create only the immutable, bundled Testnet files. Existing files must match
/// the release exactly; user or corrupted data is never silently replaced.
pub fn prepare_default_testnet_files() -> Result<PathBuf, String> {
    let directory = default_testnet_node_dir()?;
    ensure_private_dir(&directory)?;
    write_embedded_file(&directory, "chain.json", TESTNET_MANIFEST)?;
    write_embedded_file(&directory, "root.json", TESTNET_ROOT)?;
    write_peers_template(&directory, TESTNET_PROFILE, "peers.json")
        .or_else(|error| {
            if error == "the peers file already exists; remove it explicitly to regenerate" {
                let path = directory.join("peers.json");
                let bytes = std::fs::read(&path).map_err(|_| error.clone())?;
                let expected = format!(
                    "{{\"version\":1,\"profile\":\"{TESTNET_PROFILE}\",\"listen\":\"off\",\"peers\":[]}}"
                );
                if bytes == expected.as_bytes() {
                    Ok(path)
                } else {
                    Err("existing Testnet peer settings do not match the bundled profile".into())
                }
            } else {
                Err(error)
            }
        })?;
    Ok(directory)
}

pub fn is_default_testnet_node(directory: &str) -> bool {
    let Ok(expected) = default_testnet_node_dir() else {
        return false;
    };
    let actual = Path::new(directory);
    match (actual.canonicalize(), expected.canonicalize()) {
        (Ok(actual), Ok(expected)) => actual == expected,
        _ => actual == expected,
    }
}

pub fn load_default_node_selector(directory: &Path) -> Result<Option<NodeRef>, String> {
    let path = directory.join("node-ref.json");
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err("cannot inspect the local node profile".into()),
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > 4096 {
                return Err("the local node profile file is invalid".into());
            }
            let node: NodeRef = serde_json::from_slice(
                &std::fs::read(path).map_err(|_| "cannot read the local node profile")?,
            )
            .map_err(|_| "the local node profile is malformed")?;
            if node.directory != directory.to_string_lossy()
                || node.profile != TESTNET_PROFILE
                || crate::backend::validate_hex(&node.public_key, 32, "node public key").is_err()
            {
                return Err("the local node profile does not match bundled Testnet".into());
            }
            Ok(Some(node))
        }
    }
}

pub fn save_default_node_selector(directory: &Path, node: &NodeRef) -> Result<(), String> {
    if node.directory != directory.to_string_lossy() || node.profile != TESTNET_PROFILE {
        return Err("the local node profile does not match bundled Testnet".into());
    }
    let path = directory.join("node-ref.json");
    let bytes = serde_json::to_vec(node).map_err(|_| "cannot encode the local node profile")?;
    write_private_new(&path, &bytes)
}

fn write_embedded_file(directory: &Path, name: &str, contents: &str) -> Result<(), String> {
    let path = directory.join(name);
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err("a bundled Testnet file is not a regular file".into());
            }
            let current = std::fs::read(&path).map_err(|_| "cannot read a bundled Testnet file")?;
            if current != contents.as_bytes() {
                return Err("an existing Testnet file differs from the bundled release".into());
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            write_private_new(&path, contents.as_bytes())
        }
        Err(_) => Err("cannot inspect a bundled Testnet file".into()),
    }
}

/// Load or create a node-only credential. It cannot unlock or spend from a
/// wallet; access is limited by the per-user data directory's filesystem ACL.
pub fn default_node_password(directory: &Path) -> Result<zeroize::Zeroizing<String>, String> {
    use std::io::Read;
    use zeroize::Zeroize;
    let path = directory.join("node.auth");
    let read = || -> Result<zeroize::Zeroizing<String>, String> {
        let metadata =
            std::fs::symlink_metadata(&path).map_err(|_| "node credential is unavailable")?;
        if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() != 64 {
            return Err("node credential file is invalid".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if metadata.nlink() != 1 || metadata.permissions().mode() & 0o077 != 0 {
                return Err("node credential file permissions are unsafe".into());
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if metadata.file_attributes() & 0x400 != 0 {
                return Err("node credential file is a reparse point".into());
            }
        }
        let mut bytes = [0u8; 64];
        let mut file = std::fs::File::open(&path).map_err(|_| "cannot open node credential")?;
        file.read_exact(&mut bytes)
            .map_err(|_| "cannot read node credential")?;
        let mut extra = [0u8; 1];
        if file
            .read(&mut extra)
            .map_err(|_| "cannot read node credential")?
            != 0
            || bytes.iter().any(|byte| !byte.is_ascii_hexdigit())
        {
            return Err("node credential file is malformed".into());
        }
        let secret =
            String::from_utf8(bytes.to_vec()).map_err(|_| "node credential file is malformed")?;
        Ok(zeroize::Zeroizing::new(secret))
    };
    match std::fs::symlink_metadata(&path) {
        Ok(_) => read(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut random = [0u8; 32];
            getrandom::fill(&mut random).map_err(|_| "secure randomness is unavailable")?;
            let secret = zeroize::Zeroizing::new(
                random
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>(),
            );
            random.zeroize();
            match write_private_new(&path, secret.as_bytes()) {
                Ok(()) => Ok(secret),
                Err(_) => read(),
            }
        }
        Err(_) => Err("cannot inspect node credential".into()),
    }
}

/// Create a directory that the node/wallet CLI will accept: a real directory,
/// not a symlink, and private on Unix.
pub fn ensure_private_dir(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("choose a directory".into());
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.is_dir() || meta.file_type().is_symlink() {
                return Err("the path exists but is not a plain directory".into());
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(path).map_err(|_| "cannot create the directory")?;
            let meta =
                std::fs::symlink_metadata(path).map_err(|_| "cannot inspect the directory")?;
            if !meta.is_dir() || meta.file_type().is_symlink() {
                return Err("the path is not a plain directory".into());
            }
        }
        Err(_) => return Err("cannot inspect the directory".into()),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| "cannot protect the directory")?;
    }
    Ok(())
}

/// Write a bounded private request file into the wallet directory. The CLI
/// rejects symlinks, hard links and group/world-readable files on Unix.
pub fn write_request_file(directory: &Path, name: &str, contents: &str) -> Result<PathBuf, String> {
    crate::backend::validate_filename(name).map_err(|error| error.to_string())?;
    if contents.len() > MAX_REQUEST {
        return Err("the request is too large".into());
    }
    if name.contains(std::path::MAIN_SEPARATOR) {
        return Err("invalid file name".into());
    }
    let path = directory.join(name);
    if !path.starts_with(directory) {
        return Err("invalid file name".into());
    }
    if let Ok(meta) = std::fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err("refusing to replace a non-regular request file".into());
        }
        return Err("the request file already exists; remove it explicitly first".into());
    }
    write_private_new(&path, contents.as_bytes())?;
    Ok(path)
}

/// Write the canonical offline peers document. It has no listener and no peers,
/// so creating an identity cannot imply a live network.
pub fn write_peers_template(
    directory: &Path,
    profile: &str,
    name: &str,
) -> Result<PathBuf, String> {
    crate::backend::validate_hex(profile, 32, "validation profile")
        .map_err(|error| error.to_string())?;
    crate::backend::validate_filename(name).map_err(|error| error.to_string())?;
    let document =
        format!("{{\"version\":1,\"profile\":\"{profile}\",\"listen\":\"off\",\"peers\":[]}}");
    if document.len() > MAX_MANIFEST {
        return Err("the peers manifest is too large".into());
    }
    let path = directory.join(name);
    if let Ok(meta) = std::fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err("refusing to replace a non-regular peers file".into());
        }
        return Err("the peers file already exists; remove it explicitly to regenerate".into());
    }
    write_private_new(&path, document.as_bytes())?;
    Ok(path)
}

/// Write and validate an operator-supplied peers document. The GUI never
/// discovers peers automatically; this only provisions explicit pinned peers.
/// DNS names are rejected because the node's contract is IP:port only.
pub fn write_peers_manifest(
    directory: &Path,
    profile: &str,
    name: &str,
    contents: &str,
) -> Result<PathBuf, String> {
    crate::backend::validate_filename(name).map_err(|error| error.to_string())?;
    validate_peers_manifest(profile, contents)?;
    let path = directory.join(name);
    if let Ok(meta) = std::fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err("refusing to replace a non-regular peers file".into());
        }
        return Err("the peers file already exists; remove it explicitly to replace it".into());
    }
    write_private_new(&path, contents.as_bytes())?;
    Ok(path)
}

/// Return whether an existing node setup is complete enough for wallet auto-start.
pub fn node_autostart_ready(
    directory: &str,
    profile: &str,
    manifest_name: &str,
    peers_file: &str,
) -> Result<(), String> {
    crate::backend::validate_directory(directory).map_err(|error| error.to_string())?;
    crate::backend::validate_hex(profile, 32, "validation profile")
        .map_err(|error| error.to_string())?;
    crate::backend::validate_filename(manifest_name).map_err(|error| error.to_string())?;
    crate::backend::validate_filename(peers_file).map_err(|error| error.to_string())?;
    let directory = Path::new(directory);
    let metadata =
        std::fs::symlink_metadata(directory).map_err(|_| "node directory is unavailable")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err("node directory must be a regular directory".into());
    }
    let manifest_path = directory.join(manifest_name);
    let metadata =
        std::fs::symlink_metadata(&manifest_path).map_err(|_| "chain manifest is unavailable")?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err("chain manifest must be a regular file".into());
    }
    if metadata.len() > MAX_NODE_MANIFEST as u64 {
        return Err("chain manifest is too large".into());
    }
    let mut manifest_bytes = Vec::with_capacity(MAX_NODE_MANIFEST + 1);
    use std::io::Read;
    std::fs::File::open(&manifest_path)
        .and_then(|file| {
            file.take(MAX_NODE_MANIFEST as u64 + 1)
                .read_to_end(&mut manifest_bytes)
        })
        .map_err(|_| "chain manifest cannot be read")?;
    if manifest_bytes.len() > MAX_NODE_MANIFEST {
        return Err("chain manifest is too large".into());
    }
    let manifest: serde_json::Value =
        serde_json::from_slice(&manifest_bytes).map_err(|_| "chain manifest is not valid JSON")?;
    let chain_file = manifest
        .get("chain_file")
        .and_then(serde_json::Value::as_str)
        .ok_or("chain manifest does not name its database")?;
    crate::backend::validate_filename(chain_file).map_err(|_| "chain database name is invalid")?;
    if chain_file == manifest_name || chain_file == peers_file {
        return Err("chain database must be a separate file".into());
    }
    let chain_path = directory.join(chain_file);
    let metadata = std::fs::symlink_metadata(&chain_path)
        .map_err(|_| "initialize or sync the chain before automatic startup")?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() == 0 {
        return Err("chain database must be an existing regular file".into());
    }

    let peers_path = directory.join(peers_file);
    let metadata =
        std::fs::symlink_metadata(&peers_path).map_err(|_| "pinned peers file is unavailable")?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err("pinned peers file must be a regular file".into());
    }
    let metadata =
        std::fs::metadata(&peers_path).map_err(|_| "pinned peers file is unavailable")?;
    if metadata.len() > MAX_MANIFEST as u64 {
        return Err("pinned peers file is too large".into());
    }
    let mut contents = Vec::with_capacity(MAX_MANIFEST + 1);
    std::fs::File::open(peers_path)
        .and_then(|file| {
            file.take(MAX_MANIFEST as u64 + 1)
                .read_to_end(&mut contents)
        })
        .map_err(|_| "pinned peers file cannot be read")?;
    if contents.len() > MAX_MANIFEST {
        return Err("pinned peers file is too large".into());
    }
    let contents = std::str::from_utf8(&contents).map_err(|_| "pinned peers file is not UTF-8")?;
    if validate_peers_manifest(profile, contents)? == 0 && !has_embedded_testnet_bootstrap(profile)
    {
        return Err("add pinned peers for this network before automatic startup".into());
    }
    Ok(())
}

fn has_embedded_testnet_bootstrap(profile: &str) -> bool {
    let Some(now) = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_secs())
    else {
        return false;
    };
    let Ok(bundle) = serde_json::from_str::<serde_json::Value>(TESTNET_BOOTSTRAP) else {
        return false;
    };
    if bundle.get("profile").and_then(serde_json::Value::as_str) != Some(profile) {
        return false;
    }
    let Some(signing_key) = bundle
        .get("signing_key")
        .and_then(serde_json::Value::as_str)
        .and_then(decode_hex::<32>)
        .and_then(|bytes| ed25519_dalek::VerifyingKey::from_bytes(&bytes).ok())
    else {
        return false;
    };
    let Some(payload_text) = bundle
        .get("fallback")
        .and_then(|fallback| fallback.get("payload"))
        .and_then(serde_json::Value::as_str)
    else {
        return false;
    };
    let Some(signature) = bundle
        .get("fallback")
        .and_then(|fallback| fallback.get("signature"))
        .and_then(serde_json::Value::as_str)
        .and_then(decode_hex::<64>)
        .map(|bytes| ed25519_dalek::Signature::from_bytes(&bytes))
    else {
        return false;
    };
    let mut message = b"Monario/signed-peers/v1\0".to_vec();
    message.extend_from_slice(payload_text.as_bytes());
    if signing_key.verify_strict(&message, &signature).is_err() {
        return false;
    }
    let Ok(payload) = serde_json::from_str::<serde_json::Value>(payload_text) else {
        return false;
    };
    let Some(peers) = payload.get("peers").and_then(serde_json::Value::as_array) else {
        return false;
    };
    let peers_document = serde_json::json!({
        "version": 1,
        "profile": profile,
        "listen": "off",
        "peers": peers,
    })
    .to_string();
    let addresses_valid = validate_peers_manifest(profile, &peers_document).is_ok()
        && peers.iter().all(|peer| {
            peer.get("address")
                .and_then(serde_json::Value::as_str)
                .and_then(|address| address.parse::<std::net::SocketAddr>().ok())
                .is_some_and(|address| is_public_bootstrap_ip(address.ip()))
        });
    addresses_valid
        && payload.get("network").and_then(serde_json::Value::as_str) == Some("testnet")
        && payload.get("profile").and_then(serde_json::Value::as_str) == Some(profile)
        && payload.get("version").and_then(serde_json::Value::as_u64) == Some(1)
        && payload
            .get("sequence")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|sequence| sequence > 0)
        && payload
            .get("expires")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|expires| expires > now)
        && (1..=16).contains(&peers.len())
}

fn decode_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; N];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let digit = |byte: u8| match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        };
        out[index] = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Some(out)
}

fn is_public_bootstrap_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            a != 0
                && a < 224
                && !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_documentation()
                && !(a == 100 && (64..=127).contains(&b))
                && !matches!((a, b, c), (192, 0, 0) | (192, 88, 99))
                && !(a == 198 && matches!(b, 18 | 19))
        }
        std::net::IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            a & 0xe000 == 0x2000
                && a != 0x2002
                && a != 0x3fff
                && !(a == 0x2001 && (b <= 0x01ff || b == 0x0db8))
        }
    }
}

fn validate_peers_manifest(profile: &str, contents: &str) -> Result<usize, String> {
    crate::backend::validate_hex(profile, 32, "validation profile")
        .map_err(|error| error.to_string())?;
    if contents.len() > MAX_MANIFEST {
        return Err("the peers manifest is too large".into());
    }
    let value: serde_json::Value =
        serde_json::from_str(contents).map_err(|_| "the peers manifest is not valid JSON")?;
    let object = value
        .as_object()
        .ok_or("the peers manifest must be a JSON object")?;
    for key in object.keys() {
        if !matches!(key.as_str(), "version" | "profile" | "listen" | "peers") {
            return Err("the peers manifest contains an unknown field".into());
        }
    }
    if object.get("version").and_then(|v| v.as_u64()) != Some(1) {
        return Err("peers manifest version must be 1".into());
    }
    if object.get("profile").and_then(|v| v.as_str()) != Some(profile) {
        return Err("peers manifest profile must match the node profile".into());
    }
    let listen = object
        .get("listen")
        .and_then(|v| v.as_str())
        .ok_or("peers manifest listen must be a string")?;
    if listen != "off" {
        listen
            .parse::<std::net::SocketAddr>()
            .map_err(|_| "listen must be 'off' or an IP:port socket address")?;
    }
    let peers = object
        .get("peers")
        .and_then(|v| v.as_array())
        .ok_or("peers manifest peers must be an array")?;
    if peers.len() > 32 {
        return Err("the peers manifest supports at most 32 peers".into());
    }
    let mut addresses = std::collections::BTreeSet::new();
    let mut keys = std::collections::BTreeSet::new();
    for peer in peers {
        let peer = peer.as_object().ok_or("each peer must be a JSON object")?;
        for key in peer.keys() {
            if !matches!(key.as_str(), "address" | "public_key") {
                return Err("a peer contains an unknown field".into());
            }
        }
        let address = peer
            .get("address")
            .and_then(|v| v.as_str())
            .ok_or("each peer needs an address")?;
        address
            .parse::<std::net::SocketAddr>()
            .map_err(|_| "peer addresses must be IP:port; DNS is not allowed")?;
        let key = peer
            .get("public_key")
            .and_then(|v| v.as_str())
            .ok_or("each peer needs a public key")?;
        crate::backend::validate_hex(key, 32, "peer public key")
            .map_err(|error| error.to_string())?;
        if !addresses.insert(address.to_owned()) || !keys.insert(key.to_owned()) {
            return Err("peer addresses and public keys must be unique".into());
        }
    }
    Ok(peers.len())
}

fn write_private_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|_| "cannot create the private file")?;
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| "cannot write the private file")?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|_| "cannot create the private file")?;
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| "cannot write the private file")?;
        Ok(())
    }
}

fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path.parent().ok_or("invalid settings path")?;
    ensure_private_dir(parent)?;
    let temp = parent.join(format!("wallet-gui.{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&temp);
    write_private_new(&temp, bytes)?;
    std::fs::rename(&temp, path).map_err(|_| "cannot commit settings")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(tag: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "monario-gui-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn settings_round_trip_and_reject_absurd_values() {
        let dir = root("state");
        let path = dir.join("settings.json");
        let mut state = PersistedState {
            wallet: Some(WalletRef {
                directory: "C:/Monario/wallet".into(),
                name: "primary".into(),
                network: Network::Test,
                wallet_id: "00".repeat(16),
                revision: 4,
            }),
            ..PersistedState::default()
        };
        state.source.external = 99_999;
        state.mining_workers = crate::backend::MAX_WORKERS + 1;
        state.node_auto_start = false;
        state.save_to(&path).unwrap();
        let loaded = PersistedState::load_from(&path);
        assert_eq!(loaded.wallet.as_ref().unwrap().name, "primary");
        assert_eq!(loaded.source.external, 10_000);
        assert_eq!(loaded.mining_workers, 1);
        assert!(!loaded.node_auto_start);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn existing_settings_default_to_system_appearance() {
        for json in [
            r#"{"version":1,"mining_workers":3}"#,
            r#"{"version":1,"mining_workers":3,"appearance":"future-mode"}"#,
        ] {
            let loaded: PersistedState = serde_json::from_str(json).unwrap();
            assert_eq!(loaded.appearance, Appearance::System);
            assert_eq!(loaded.mining_workers, 3);
            assert!(loaded.node_auto_start);
        }
    }

    #[test]
    fn node_auto_start_requires_an_initialized_chain_and_valid_peer_source() {
        let dir = root("node-autostart");
        let profile = "ab".repeat(32);
        let manifest = dir.join("chain.json");
        std::fs::write(&manifest, br#"{"chain_file":"chain.sqlite"}"#).unwrap();
        std::fs::write(dir.join("chain.sqlite"), b"initialized fixture").unwrap();
        let empty_peers =
            format!(r#"{{"version":1,"profile":"{profile}","listen":"off","peers":[]}}"#);
        std::fs::write(dir.join("peers.json"), empty_peers).unwrap();
        assert!(
            node_autostart_ready(dir.to_str().unwrap(), &profile, "chain.json", "peers.json")
                .is_err()
        );

        std::fs::write(
            dir.join("peers.json"),
            format!(
                r#"{{"version":1,"profile":"{profile}","listen":"off","peers":[{{"address":"example.invalid:19445","public_key":"{}"}}]}}"#,
                "cd".repeat(32)
            ),
        )
        .unwrap();
        assert!(
            node_autostart_ready(dir.to_str().unwrap(), &profile, "chain.json", "peers.json")
                .is_err()
        );

        let peers = format!(
            r#"{{"version":1,"profile":"{profile}","listen":"off","peers":[{{"address":"127.0.0.1:19445","public_key":"{}"}}]}}"#,
            "cd".repeat(32)
        );
        std::fs::write(dir.join("peers.json"), peers).unwrap();
        assert!(
            node_autostart_ready(dir.to_str().unwrap(), &profile, "chain.json", "peers.json")
                .is_ok()
        );
        assert!(
            node_autostart_ready(
                dir.to_str().unwrap(),
                &profile,
                "missing.json",
                "peers.json"
            )
            .is_err()
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn auto_start_accepts_empty_peers_only_for_embedded_testnet_profile() {
        let dir = root("signed-bootstrap");
        let profile =
            serde_json::from_str::<serde_json::Value>(TESTNET_BOOTSTRAP).unwrap()["profile"]
                .as_str()
                .unwrap()
                .to_owned();
        std::fs::write(dir.join("chain.json"), br#"{"chain_file":"chain.sqlite"}"#).unwrap();
        std::fs::write(dir.join("chain.sqlite"), b"initialized fixture").unwrap();
        std::fs::write(
            dir.join("peers.json"),
            format!(r#"{{"version":1,"profile":"{profile}","listen":"off","peers":[]}}"#),
        )
        .unwrap();
        assert!(
            node_autostart_ready(dir.to_str().unwrap(), &profile, "chain.json", "peers.json")
                .is_ok()
        );
        assert!(
            node_autostart_ready(
                dir.to_str().unwrap(),
                &"ab".repeat(32),
                "chain.json",
                "peers.json"
            )
            .is_err()
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn legacy_pool_settings_do_not_enable_a_removed_preset() {
        let mut removed: PersistedState =
            serde_json::from_str(r#"{"mining_pool_mode":"official","mining_workers":4}"#).unwrap();
        sanitize(&mut removed);
        assert_eq!(removed.mining_pool_mode, PoolMode::Solo);
        assert_eq!(removed.mining_workers, 4);
        let mut custom: PersistedState = serde_json::from_str(
            r#"{"mining_pool_mode":"custom","mining_pool_address":"[2001:db8::1]:19444"}"#,
        )
        .unwrap();
        sanitize(&mut custom);
        assert_eq!(custom.mining_pool_mode, PoolMode::Custom);
        assert_eq!(custom.mining_pool_address, "2001:db8::1");
        assert_eq!(custom.mining_pool_port, "19444");
    }

    #[test]
    fn network_switch_preserves_isolated_profiles() {
        let dir = root("networks");
        let active = dir.join("wallet-gui.json");
        let mut test = PersistedState::default();
        assert_eq!(test.network(), Network::Test);
        assert_eq!(test.appearance, Appearance::System);
        test.appearance = Appearance::Dark;
        test.source.profile = "11".repeat(32);
        test.mining_address = "test address".into();
        let mut main = test.switch_network_at(&active, Network::Main).unwrap();
        assert_eq!(main.network(), Network::Main);
        assert!(main.source.profile.is_empty());
        assert!(main.mining_address.is_empty());
        assert_eq!(main.appearance, Appearance::Dark);
        main.appearance = Appearance::Light;
        main.source.profile = "22".repeat(32);
        let restored = main.switch_network_at(&active, Network::Test).unwrap();
        assert_eq!(restored.source.profile, test.source.profile);
        assert_eq!(restored.mining_address, test.mining_address);
        assert_eq!(restored.appearance, Appearance::Light);
        let restored = restored.switch_network_at(&active, Network::Main).unwrap();
        assert_eq!(restored.source.profile, main.source.profile);
        let reopened = PersistedState::load_from(&active);
        assert_eq!(reopened.network(), Network::Main);
        assert_eq!(reopened.appearance, Appearance::Light);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_or_oversized_settings_fall_back_to_defaults() {
        let dir = root("badstate");
        assert_eq!(
            PersistedState::load_from(&dir.join("missing.json")).version,
            CONFIG_VERSION
        );
        let path = dir.join("large.json");
        std::fs::write(&path, vec![b'x'; (MAX_CONFIG + 1) as usize]).unwrap();
        assert_eq!(PersistedState::load_from(&path).version, CONFIG_VERSION);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn request_files_are_private_and_refuse_overwrite() {
        let dir = root("request");
        let path = write_request_file(&dir, "gui-send.json", r#"{"version":1}"#).unwrap();
        assert!(path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert!(write_request_file(&dir, "gui-send.json", r#"{"version":1,"x":2}"#).is_err());
        std::fs::remove_file(&path).unwrap();
        let path = write_request_file(&dir, "gui-send.json", r#"{"version":1,"x":2}"#).unwrap();
        assert!(std::fs::read_to_string(&path).unwrap().contains("\"x\":2"));
        assert!(write_request_file(&dir, "../escape.json", "{}").is_err());
        assert!(write_request_file(&dir, "bad name.json", "{}").is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn peers_template_is_canonical_offline_and_never_overwrites() {
        let dir = root("peers");
        let profile = "ab".repeat(32);
        let path = write_peers_template(&dir, &profile, "peers.json").unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"listen\":\"off\""));
        assert!(text.contains("\"peers\":[]"));
        assert!(text.contains(&profile));
        assert!(write_peers_template(&dir, &profile, "peers.json").is_err());
        assert!(write_peers_template(&dir, "not-hex", "peers.json").is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn private_directory_helper_creates_and_rejects_files() {
        let dir = root("private");
        let target = dir.join("node");
        ensure_private_dir(&target).unwrap();
        assert!(target.is_dir());
        let file = dir.join("not-a-dir");
        std::fs::write(&file, b"x").unwrap();
        assert!(ensure_private_dir(&file).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(test)]
mod manifest_tests {
    use super::*;

    fn root(tag: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "monario-gui-manifest-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn peers_manifest_is_validated_before_write() {
        let dir = root("valid");
        let profile = "ab".repeat(32);
        let good = format!(r#"{{"version":1,"profile":"{profile}","listen":"off","peers":[]}}"#);
        let path = write_peers_manifest(&dir, &profile, "peers.json", &good).unwrap();
        assert!(path.is_file());
        assert!(write_peers_manifest(&dir, &profile, "peers.json", &good).is_err());
        std::fs::remove_file(&path).unwrap();
        let with_peer = format!(
            r#"{{"version":1,"profile":"{profile}","listen":"127.0.0.1:9000","peers":[{{"address":"127.0.0.1:9001","public_key":"{}"}}]}}"#,
            "cd".repeat(32)
        );
        write_peers_manifest(&dir, &profile, "peers.json", &with_peer).unwrap();
        std::fs::remove_file(dir.join("peers.json")).unwrap();
        for bad in [
            format!(r#"{{"version":2,"profile":"{profile}","listen":"off","peers":[]}}"#),
            format!(
                r#"{{"version":1,"profile":"{}","listen":"off","peers":[]}}"#,
                "00".repeat(32)
            ),
            format!(
                r#"{{"version":1,"profile":"{profile}","listen":"example.com:9000","peers":[]}}"#
            ),
            format!(
                r#"{{"version":1,"profile":"{profile}","listen":"off","peers":[{{"address":"example.com:9001","public_key":"{}"}}]}}"#,
                "cd".repeat(32)
            ),
            format!(
                r#"{{"version":1,"profile":"{profile}","listen":"off","peers":[{{"address":"127.0.0.1:9001","public_key":"{}"}},{{"address":"127.0.0.1:9001","public_key":"{}"}}]}}"#,
                "cd".repeat(32),
                "ef".repeat(32)
            ),
            format!(r#"{{"version":1,"profile":"{profile}","listen":"off","peers":[],"extra":1}}"#),
        ] {
            assert!(
                write_peers_manifest(&dir, &profile, "bad.json", &bad).is_err(),
                "{bad}"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn chain_source(dir: &Path, profile: &str) -> ChainSource {
        ChainSource {
            directory: dir.to_string_lossy().into_owned(),
            manifest: "chain.json".into(),
            profile: profile.to_owned(),
            ..ChainSource::default()
        }
    }

    #[test]
    fn selected_consensus_routes_v6_and_rejects_unknown_profiles() {
        let dir = root("consensus-routing");
        let manifest: serde_json::Value =
            serde_json::from_str(TESTNET_MANIFEST).expect("bundled manifest is valid");
        let profile = if cfg!(feature = "pq-testnet") {
            #[cfg(feature = "pq-testnet")]
            {
                monario_node::cli::manifest::profile(&serde_json::to_vec(&manifest).unwrap())
                    .unwrap()
                    .0
            }
            #[cfg(not(feature = "pq-testnet"))]
            unreachable!()
        } else {
            [0x33; 32]
        };
        let profile_hex = profile
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        std::fs::write(
            dir.join("chain.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        assert!(!source_uses_pq_testnet(&chain_source(&dir, &profile_hex)).unwrap());

        let mut unknown = manifest;
        unknown["consensus"] = serde_json::json!("future-consensus");
        std::fs::write(
            dir.join("chain.json"),
            serde_json::to_vec(&unknown).unwrap(),
        )
        .unwrap();
        assert!(source_uses_pq_testnet(&chain_source(&dir, &profile_hex)).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(feature = "pq-testnet")]
    #[test]
    fn pq_consensus_routing_requires_a_valid_matching_manifest_profile() {
        let dir = root("pq-consensus-routing");
        let mut manifest: serde_json::Value =
            serde_json::from_str(TESTNET_MANIFEST).expect("bundled manifest is valid");
        manifest["consensus"] = serde_json::json!("pq-testnet-transparent-v2");
        let bytes = serde_json::to_vec(&manifest).unwrap();
        let (profile, parsed) = monario_node::cli::manifest::profile(&bytes).unwrap();
        assert_eq!(
            parsed.consensus,
            monario_node::cli::manifest::Consensus::PqTestnetTransparentV2
        );
        std::fs::write(dir.join("chain.json"), bytes).unwrap();
        let profile_hex = profile
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert!(source_uses_pq_testnet(&chain_source(&dir, &profile_hex)).unwrap());
        assert!(source_uses_pq_testnet(&chain_source(&dir, &"00".repeat(32))).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
