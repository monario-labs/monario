use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const RELEASES_API_URL: &str =
    "https://api.github.com/repos/monario-labs/monario/releases?per_page=20";
const RELEASE_DOWNLOAD_BASE: &str = "https://github.com/monario-labs/monario/releases/download/";
const MAX_RELEASES_BYTES: u64 = 512 * 1024;
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
const MAX_SIGNATURE_BYTES: u64 = 256;
const MAX_PACKAGE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_UPDATE_FILE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_MANIFEST_AGE: u64 = 90 * 24 * 60 * 60;
const UPDATE_BUNDLE_MAGIC: &[u8; 8] = b"MONUPD01";
// Ed25519 root used only to authenticate Monario Testnet desktop updates.
const RELEASE_KEY: [u8; 32] = [
    0x24, 0x44, 0xb0, 0xbf, 0x1d, 0x89, 0xd9, 0x05, 0xd4, 0x80, 0x66, 0x05, 0x10, 0x49, 0xe0, 0x25,
    0x51, 0x61, 0xd7, 0xdc, 0xf7, 0xc6, 0x3d, 0x13, 0xcc, 0x4f, 0x85, 0x62, 0xd0, 0x5e, 0x07, 0x74,
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VerifiedUpdate {
    pub version: String,
    pub asset_name: String,
    pub sha256: [u8; 32],
    pub size: u64,
    release_tag: String,
    manifest: Vec<u8>,
    signature: Vec<u8>,
}

#[derive(Debug, Deserialize)]
struct GitHubRelease {
    tag_name: String,
    draft: bool,
    prerelease: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UpdateStage {
    pub version: String,
    pub version_dir: PathBuf,
    pub executable: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: u8,
    channel: String,
    version: String,
    issued_unix: u64,
    expires_unix: u64,
    assets: Vec<Asset>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Asset {
    platform: String,
    name: String,
    sha256: String,
    size: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CheckResult {
    Current,
    Available,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum UpdateError {
    Network,
    NoRelease,
    InvalidManifest,
    InvalidSignature,
    ExpiredManifest,
    NoPlatformPackage,
    Download,
    PackageMismatch,
    Save,
    Install,
}

impl UpdateError {
    pub(crate) fn message(&self) -> &'static str {
        match self {
            Self::Network => "Could not reach the Monario release service.",
            Self::NoRelease => "No signed Testnet update has been published yet.",
            Self::InvalidManifest => "The signed update information is invalid.",
            Self::InvalidSignature => "The update signature could not be verified.",
            Self::ExpiredManifest => "The signed update information has expired.",
            Self::NoPlatformPackage => "No signed update package is available for this device.",
            Self::Download => "The update package could not be downloaded.",
            Self::PackageMismatch => "The downloaded package did not match its signed details.",
            Self::Save => "Could not save the verified update package.",
            Self::Install => "The verified update could not be installed for this user.",
        }
    }
}

pub(crate) fn check_latest() -> Result<(CheckResult, Option<VerifiedUpdate>), UpdateError> {
    let release_tag = fetch_latest_testnet_release_tag()?;
    let release_url = format!("{RELEASE_DOWNLOAD_BASE}{release_tag}/");
    let manifest_bytes = fetch(
        &format!("{release_url}update-manifest.json"),
        MAX_MANIFEST_BYTES,
    )?;
    let signature_bytes = fetch(
        &format!("{release_url}update-manifest.sig"),
        MAX_SIGNATURE_BYTES,
    )?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| UpdateError::ExpiredManifest)?
        .as_secs();
    let update = verify_manifest_for_release(
        &manifest_bytes,
        &signature_bytes,
        RELEASE_KEY,
        platform(),
        now,
        &release_tag,
    )?;
    if semver::Version::parse(&update.version).map_err(|_| UpdateError::InvalidManifest)?
        <= semver::Version::parse(env!("CARGO_PKG_VERSION"))
            .map_err(|_| UpdateError::InvalidManifest)?
    {
        return Ok((CheckResult::Current, None));
    }
    Ok((CheckResult::Available, Some(update)))
}

pub(crate) fn stage(update: &VerifiedUpdate) -> Result<UpdateStage, UpdateError> {
    let root = prepare_versions_directory(&versions_directory()?)?;

    let url = format!(
        "{RELEASE_DOWNLOAD_BASE}{}/{}",
        update.release_tag, update.asset_name
    );
    let mut response = request(&url, UpdateError::Download)?;
    if response.status().as_u16() != 200 {
        return Err(UpdateError::Download);
    }
    let mut pending = tempfile::NamedTempFile::new_in(&root).map_err(|_| UpdateError::Save)?;
    let mut digest = Sha256::new();
    let mut total = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    let mut reader = response.body_mut().as_reader();
    loop {
        let count = reader
            .read(&mut buffer)
            .map_err(|_| UpdateError::Download)?;
        if count == 0 {
            break;
        }
        total = total
            .checked_add(count as u64)
            .filter(|length| *length <= update.size && *length <= MAX_PACKAGE_BYTES)
            .ok_or(UpdateError::PackageMismatch)?;
        digest.update(&buffer[..count]);
        pending
            .write_all(&buffer[..count])
            .map_err(|_| UpdateError::Save)?;
    }
    let actual_digest: [u8; 32] = digest.finalize().into();
    if !verify_package_digest(update, total, &actual_digest) {
        return Err(UpdateError::PackageMismatch);
    }
    pending
        .as_file()
        .sync_all()
        .map_err(|_| UpdateError::Save)?;

    let mut package = pending.reopen().map_err(|_| UpdateError::Install)?;
    stage_bundle(&mut package, &root, update)
}

fn stage_bundle(
    package: &mut impl Read,
    root: &Path,
    update: &VerifiedUpdate,
) -> Result<UpdateStage, UpdateError> {
    let version = semver::Version::parse(&update.version).map_err(|_| UpdateError::Install)?;
    let version_dir = (0u32..10_000)
        .map(|attempt| {
            root.join(format!(
                "{}+{}.r{attempt:04}",
                version,
                hex_prefix(&update.sha256)
            ))
        })
        .find(|candidate| !candidate.exists())
        .ok_or(UpdateError::Install)?;
    let staging = tempfile::Builder::new()
        .prefix(".stage-")
        .tempdir_in(root)
        .map_err(|_| UpdateError::Install)?;
    set_private_directory(staging.path())?;
    extract_bundle(package, staging.path(), &update.version)?;
    write_synced_new(
        staging.path().join("update-manifest.json"),
        &update.manifest,
    )?;
    write_synced_new(
        staging.path().join("update-manifest.sig"),
        &update.signature,
    )?;
    write_synced_new(staging.path().join(".version"), update.version.as_bytes())?;
    let gui_name = gui_executable_name();
    let executable = staging.path().join(gui_name);
    if !executable.is_file() {
        return Err(UpdateError::Install);
    }
    let staging_path = staging.keep();
    fs::rename(&staging_path, &version_dir).map_err(|_| {
        let _ = fs::remove_dir_all(&staging_path);
        UpdateError::Install
    })?;
    if sync_directory(root).is_err() {
        let _ = File::create(version_dir.join(".failed"));
        return Err(UpdateError::Install);
    }
    Ok(UpdateStage {
        version: version.to_string(),
        executable: version_dir.join(gui_name),
        version_dir,
    })
}

fn write_synced_new(path: PathBuf, bytes: &[u8]) -> Result<(), UpdateError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|_| UpdateError::Install)?;
    file.write_all(bytes).map_err(|_| UpdateError::Install)?;
    file.sync_all().map_err(|_| UpdateError::Install)
}

pub(crate) fn install_and_restart(stage: &UpdateStage) -> Result<(), UpdateError> {
    let mut child = match Command::new(&stage.executable)
        .current_dir(&stage.version_dir)
        .spawn()
    {
        Ok(child) => child,
        Err(_) => {
            mark_failed(&stage.version_dir);
            return Err(UpdateError::Install);
        }
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        match child.try_wait() {
            Err(_) => {
                mark_failed(&stage.version_dir);
                return Err(UpdateError::Install);
            }
            Ok(Some(_)) => {
                mark_failed(&stage.version_dir);
                return Err(UpdateError::Install);
            }
            Ok(None) if std::time::Instant::now() >= deadline => return Ok(()),
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

fn mark_failed(directory: &Path) {
    let _ = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(directory.join(".failed"));
}

pub(crate) fn launch_staged_version() -> bool {
    let Ok(path) = versions_directory() else {
        return false;
    };
    if !path.is_dir() {
        return false;
    }
    let Ok(root) = validate_versions_directory(&path) else {
        return false;
    };
    let current = semver::Version::parse(env!("CARGO_PKG_VERSION")).ok();
    let Some((_, directory, executable)) = newest_staged(&root, current.as_ref()) else {
        return false;
    };
    let Ok(mut child) = Command::new(executable).current_dir(&directory).spawn() else {
        mark_failed(&directory);
        return false;
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        match child.try_wait() {
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Ok(None) => return true,
            _ => {
                mark_failed(&directory);
                return false;
            }
        }
    }
}

fn newest_staged(
    root: &Path,
    current: Option<&semver::Version>,
) -> Option<(semver::Version, PathBuf, PathBuf)> {
    let entries = fs::read_dir(root).ok()?;
    let mut candidates = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let path = entry.path();
            if !path.is_dir() || path.join(".failed").exists() {
                return None;
            }
            semver::Version::parse(entry.file_name().to_str()?).ok()?;
            let version_path = path.join(".version");
            let metadata = fs::symlink_metadata(&version_path).ok()?;
            if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > 64 {
                return None;
            }
            let mut version_bytes = Vec::with_capacity(metadata.len() as usize);
            File::open(version_path)
                .ok()?
                .take(65)
                .read_to_end(&mut version_bytes)
                .ok()?;
            if version_bytes.len() > 64 {
                return None;
            }
            let version = semver::Version::parse(std::str::from_utf8(&version_bytes).ok()?).ok()?;
            if version.build != semver::BuildMetadata::EMPTY {
                return None;
            }
            if current.is_some_and(|installed| version <= *installed) {
                return None;
            }
            let executable = path.join(gui_executable_name());
            executable.is_file().then_some((version, path, executable))
        })
        .collect::<Vec<_>>();
    candidates.sort_by(|left, right| {
        right
            .0
            .cmp(&left.0)
            .then_with(|| right.1.file_name().cmp(&left.1.file_name()))
    });
    candidates.into_iter().next()
}

fn versions_directory() -> Result<PathBuf, UpdateError> {
    #[cfg(target_os = "windows")]
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    #[cfg(target_os = "macos")]
    let base = std::env::var_os("HOME").map(|home| {
        PathBuf::from(home)
            .join("Library")
            .join("Application Support")
    });
    #[cfg(target_os = "linux")]
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local").join("share"))
        });
    base.filter(|path| path.is_absolute())
        .map(|path| path.join("Monario").join("Wallet").join("versions"))
        .ok_or(UpdateError::Install)
}

fn prepare_versions_directory(path: &Path) -> Result<PathBuf, UpdateError> {
    let base = path
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .ok_or(UpdateError::Install)?;
    fs::create_dir_all(base).map_err(|_| UpdateError::Install)?;
    let canonical_base = fs::canonicalize(base).map_err(|_| UpdateError::Install)?;
    let mut canonical_path = canonical_base;
    for component in ["Monario", "Wallet", "versions"] {
        canonical_path.push(component);
        match fs::create_dir(&canonical_path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(UpdateError::Install),
        }
        let metadata = fs::symlink_metadata(&canonical_path).map_err(|_| UpdateError::Install)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(UpdateError::Install);
        }
    }
    let canonical_path = validate_versions_directory(path)?;
    set_private_directory(&canonical_path)?;
    Ok(canonical_path)
}

fn validate_versions_directory(path: &Path) -> Result<PathBuf, UpdateError> {
    let expected_base = path
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .ok_or(UpdateError::Install)?;
    let canonical_base = fs::canonicalize(expected_base).map_err(|_| UpdateError::Install)?;
    let canonical_path = fs::canonicalize(path).map_err(|_| UpdateError::Install)?;
    let expected_path = canonical_base
        .join("Monario")
        .join("Wallet")
        .join("versions");
    if canonical_path != expected_path {
        return Err(UpdateError::Install);
    }
    Ok(canonical_path)
}

fn gui_executable_name() -> &'static str {
    if cfg!(target_os = "windows") {
        "monario-wallet-gui.exe"
    } else {
        "monario-wallet-gui"
    }
}

fn hex_prefix(hash: &[u8; 32]) -> String {
    hash[..8].iter().map(|byte| format!("{byte:02x}")).collect()
}

fn set_private_directory(path: &Path) -> Result<(), UpdateError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|_| UpdateError::Install)?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn sync_directory(path: &Path) -> Result<(), UpdateError> {
    #[cfg(unix)]
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| UpdateError::Install)?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn extract_bundle(
    reader: &mut impl Read,
    destination: &Path,
    expected_version: &str,
) -> Result<(), UpdateError> {
    let mut magic = [0u8; 8];
    reader
        .read_exact(&mut magic)
        .map_err(|_| UpdateError::Install)?;
    if &magic != UPDATE_BUNDLE_MAGIC {
        return Err(UpdateError::Install);
    }
    let version_len = read_u16(reader)? as usize;
    if !(1..=64).contains(&version_len) {
        return Err(UpdateError::Install);
    }
    let mut version = vec![0u8; version_len];
    reader
        .read_exact(&mut version)
        .map_err(|_| UpdateError::Install)?;
    if std::str::from_utf8(&version).map_err(|_| UpdateError::Install)? != expected_version
        || semver::Version::parse(expected_version).is_err()
    {
        return Err(UpdateError::PackageMismatch);
    }
    let count = read_u16(reader)?;
    if count != 4 {
        return Err(UpdateError::Install);
    }
    let mut seen = BTreeSet::new();
    for _ in 0..count {
        let name_len = read_u16(reader)? as usize;
        let size = read_u64(reader)?;
        let mut expected_hash = [0u8; 32];
        reader
            .read_exact(&mut expected_hash)
            .map_err(|_| UpdateError::Install)?;
        if !(1..=64).contains(&name_len) || size == 0 || size > MAX_UPDATE_FILE_BYTES {
            return Err(UpdateError::Install);
        }
        let mut name = vec![0u8; name_len];
        reader
            .read_exact(&mut name)
            .map_err(|_| UpdateError::Install)?;
        let name = std::str::from_utf8(&name).map_err(|_| UpdateError::Install)?;
        if !allowed_update_file(name) || !seen.insert(name.to_owned()) {
            return Err(UpdateError::Install);
        }
        let path = destination.join(name);
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|_| UpdateError::Install)?;
        let mut remaining = size;
        let mut digest = Sha256::new();
        let mut buffer = [0u8; 64 * 1024];
        while remaining > 0 {
            let count = usize::try_from(remaining.min(buffer.len() as u64))
                .map_err(|_| UpdateError::Install)?;
            reader
                .read_exact(&mut buffer[..count])
                .map_err(|_| UpdateError::Install)?;
            digest.update(&buffer[..count]);
            output
                .write_all(&buffer[..count])
                .map_err(|_| UpdateError::Install)?;
            remaining -= count as u64;
        }
        let actual_hash: [u8; 32] = digest.finalize().into();
        if actual_hash != expected_hash {
            return Err(UpdateError::PackageMismatch);
        }
        output.sync_all().map_err(|_| UpdateError::Install)?;
        set_executable(&path)?;
    }
    let mut extra = [0u8; 1];
    if reader.read(&mut extra).map_err(|_| UpdateError::Install)? != 0
        || seen.len() != 4
        || !seen.contains(gui_executable_name())
    {
        return Err(UpdateError::Install);
    }
    Ok(())
}

fn allowed_update_file(name: &str) -> bool {
    let expected = if cfg!(target_os = "windows") {
        [
            "monario-wallet-gui.exe",
            "monario-wallet.exe",
            "monario-node.exe",
            "monario-launch.exe",
        ]
    } else {
        [
            "monario-wallet-gui",
            "monario-wallet",
            "monario-node",
            "monario-launch",
        ]
    };
    expected.contains(&name)
}

fn set_executable(path: &Path) -> Result<(), UpdateError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|_| UpdateError::Install)?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn read_u16(reader: &mut impl Read) -> Result<u16, UpdateError> {
    let mut bytes = [0u8; 2];
    reader
        .read_exact(&mut bytes)
        .map_err(|_| UpdateError::Install)?;
    Ok(u16::from_le_bytes(bytes))
}

fn read_u64(reader: &mut impl Read) -> Result<u64, UpdateError> {
    let mut bytes = [0u8; 8];
    reader
        .read_exact(&mut bytes)
        .map_err(|_| UpdateError::Install)?;
    Ok(u64::from_le_bytes(bytes))
}

fn verify_package_digest(update: &VerifiedUpdate, size: u64, digest: &[u8]) -> bool {
    size == update.size && size <= MAX_PACKAGE_BYTES && digest == update.sha256
}

fn fetch(url: &str, maximum: u64) -> Result<Vec<u8>, UpdateError> {
    let mut response = request(url, UpdateError::Network)?;
    if response.status().as_u16() != 200 {
        if response.status().as_u16() == 404 {
            return Err(UpdateError::NoRelease);
        }
        return Err(UpdateError::Network);
    }
    let mut bytes = Vec::new();
    response
        .body_mut()
        .as_reader()
        .take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| UpdateError::Network)?;
    if bytes.len() as u64 > maximum {
        return Err(UpdateError::InvalidManifest);
    }
    Ok(bytes)
}

fn fetch_latest_testnet_release_tag() -> Result<String, UpdateError> {
    let releases = fetch(RELEASES_API_URL, MAX_RELEASES_BYTES)?;
    select_latest_testnet_release_tag(&releases)
}

fn select_latest_testnet_release_tag(raw: &[u8]) -> Result<String, UpdateError> {
    if raw.is_empty() || raw.len() as u64 > MAX_RELEASES_BYTES {
        return Err(UpdateError::InvalidManifest);
    }
    let releases: Vec<GitHubRelease> =
        serde_json::from_slice(raw).map_err(|_| UpdateError::InvalidManifest)?;
    if releases.len() > 20 {
        return Err(UpdateError::InvalidManifest);
    }
    let mut latest: Option<(semver::Version, String)> = None;
    for release in releases {
        if release.draft || !release.prerelease {
            continue;
        }
        let Some(version_text) = release.tag_name.strip_prefix('v') else {
            continue;
        };
        let Ok(version) = semver::Version::parse(version_text) else {
            continue;
        };
        let prerelease = version.pre.as_str();
        let Some(sequence) = prerelease.strip_prefix("testnet-preview.") else {
            continue;
        };
        if sequence.is_empty()
            || !sequence.bytes().all(|byte| byte.is_ascii_digit())
            || (sequence.len() > 1 && sequence.starts_with('0'))
            || version.build != semver::BuildMetadata::EMPTY
            || format!("v{version}") != release.tag_name
        {
            continue;
        }
        if latest
            .as_ref()
            .is_none_or(|(current, _)| version > *current)
        {
            latest = Some((version, release.tag_name));
        }
    }
    latest.map(|(_, tag)| tag).ok_or(UpdateError::NoRelease)
}

fn request(url: &str, error: UpdateError) -> Result<ureq::http::Response<ureq::Body>, UpdateError> {
    let agent = agent();
    let mut current = url.to_owned();
    for redirect in 0..=3 {
        let response = agent.get(&current).call().map_err(|_| error.clone())?;
        if (300..400).contains(&response.status().as_u16()) {
            if redirect == 3 {
                return Err(error);
            }
            let location = response
                .headers()
                .get("location")
                .and_then(|value| value.to_str().ok())
                .ok_or_else(|| error.clone())?;
            if !trusted_redirect(location) {
                return Err(error);
            }
            current = location.to_owned();
        } else {
            return Ok(response);
        }
    }
    Err(error)
}

fn trusted_redirect(location: &str) -> bool {
    let Ok(url) = url::Url::parse(location) else {
        return false;
    };
    url.scheme() == "https"
        && matches!(
            url.host_str(),
            Some("api.github.com")
                | Some("github.com")
                | Some("release-assets.githubusercontent.com")
                | Some("objects.githubusercontent.com")
        )
        && url.username().is_empty()
        && url.password().is_none()
        && url.port_or_known_default() == Some(443)
        && url.fragment().is_none()
}

fn agent() -> ureq::Agent {
    use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

    ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .proxy(None)
        .timeout_global(Some(Duration::from_secs(15)))
        .tls_config(
            TlsConfig::builder()
                .provider(TlsProvider::NativeTls)
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
        )
        .build()
        .new_agent()
}

fn platform() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => "windows-x86_64",
        ("linux", "x86_64") => "linux-x86_64",
        ("macos", "x86_64") => "macos-x86_64",
        ("macos", "aarch64") => "macos-arm64",
        _ => "unsupported",
    }
}

#[cfg(test)]
fn verify_manifest(
    raw: &[u8],
    signature_hex: &[u8],
    public_key: [u8; 32],
    current_platform: &str,
    now: u64,
) -> Result<VerifiedUpdate, UpdateError> {
    verify_manifest_for_release(
        raw,
        signature_hex,
        public_key,
        current_platform,
        now,
        "v0.1.0-testnet-preview.3",
    )
}

fn verify_manifest_for_release(
    raw: &[u8],
    signature_hex: &[u8],
    public_key: [u8; 32],
    current_platform: &str,
    now: u64,
    release_tag: &str,
) -> Result<VerifiedUpdate, UpdateError> {
    if raw.is_empty() || raw.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(UpdateError::InvalidManifest);
    }
    let signature_hex =
        std::str::from_utf8(signature_hex).map_err(|_| UpdateError::InvalidSignature)?;
    let signature_bytes = decode_hex::<64>(signature_hex).ok_or(UpdateError::InvalidSignature)?;
    let signature = Signature::from_bytes(&signature_bytes);
    let key = VerifyingKey::from_bytes(&public_key).map_err(|_| UpdateError::InvalidSignature)?;
    key.verify(raw, &signature)
        .map_err(|_| UpdateError::InvalidSignature)?;

    let manifest: Manifest =
        serde_json::from_slice(raw).map_err(|_| UpdateError::InvalidManifest)?;
    let version =
        semver::Version::parse(&manifest.version).map_err(|_| UpdateError::InvalidManifest)?;
    if manifest.schema != 1
        || manifest.channel != "testnet"
        || manifest.assets.is_empty()
        || manifest.assets.len() > 4
        || version.build != semver::BuildMetadata::EMPTY
    {
        return Err(UpdateError::InvalidManifest);
    }
    if manifest.issued_unix > now.saturating_add(300)
        || manifest.expires_unix <= now
        || manifest.expires_unix <= manifest.issued_unix
        || manifest.expires_unix.saturating_sub(manifest.issued_unix) > MAX_MANIFEST_AGE
    {
        return Err(UpdateError::ExpiredManifest);
    }
    let mut platforms = std::collections::BTreeSet::new();
    let mut selected = None;
    for asset in manifest.assets {
        if !platforms.insert(asset.platform.clone())
            || expected_asset(&asset.platform) != Some(asset.name.as_str())
            || asset.size == 0
            || asset.size > MAX_PACKAGE_BYTES
        {
            return Err(UpdateError::InvalidManifest);
        }
        let digest = decode_hex::<32>(&asset.sha256).ok_or(UpdateError::InvalidManifest)?;
        if asset.platform == current_platform {
            selected = Some(VerifiedUpdate {
                version: manifest.version.clone(),
                asset_name: asset.name,
                sha256: digest,
                size: asset.size,
                release_tag: release_tag.to_owned(),
                manifest: raw.to_vec(),
                signature: signature_hex.as_bytes().to_vec(),
            });
        }
    }
    selected.ok_or(UpdateError::NoPlatformPackage)
}

fn expected_asset(platform: &str) -> Option<&'static str> {
    match platform {
        "windows-x86_64" => Some("monario-testnet-update-windows-x86_64.monupd"),
        "linux-x86_64" => Some("monario-testnet-update-linux-x86_64.monupd"),
        "macos-x86_64" => Some("monario-testnet-update-macos-x86_64.monupd"),
        "macos-arm64" => Some("monario-testnet-update-macos-arm64.monupd"),
        _ => None,
    }
}

fn decode_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return None;
    }
    let mut result = [0u8; N];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        result[index] = (hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?;
    }
    Some(result)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn bundle(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut bytes = UPDATE_BUNDLE_MAGIC.to_vec();
        bytes.extend_from_slice(&5u16.to_le_bytes());
        bytes.extend_from_slice(b"0.2.0");
        bytes.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        for (name, contents) in entries {
            bytes.extend_from_slice(&(name.len() as u16).to_le_bytes());
            bytes.extend_from_slice(&(contents.len() as u64).to_le_bytes());
            bytes.extend_from_slice(&Sha256::digest(contents));
            bytes.extend_from_slice(name.as_bytes());
            bytes.extend_from_slice(contents);
        }
        bytes
    }

    fn update_names() -> [&'static str; 4] {
        [
            if cfg!(target_os = "windows") {
                "monario-wallet-gui.exe"
            } else {
                "monario-wallet-gui"
            },
            if cfg!(target_os = "windows") {
                "monario-wallet.exe"
            } else {
                "monario-wallet"
            },
            if cfg!(target_os = "windows") {
                "monario-node.exe"
            } else {
                "monario-node"
            },
            if cfg!(target_os = "windows") {
                "monario-launch.exe"
            } else {
                "monario-launch"
            },
        ]
    }

    fn signed(raw: &[u8]) -> (SigningKey, Vec<u8>) {
        let key = SigningKey::from_bytes(&[7; 32]);
        let signature = key.sign(raw).to_bytes();
        (
            key,
            signature
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
                .into_bytes(),
        )
    }

    fn manifest(extra: &str, expires: u64) -> Vec<u8> {
        format!(
            r#"{{"schema":1,"channel":"testnet","version":"0.2.0","issued_unix":1000,"expires_unix":{expires},"assets":[{{"platform":"windows-x86_64","name":"monario-testnet-update-windows-x86_64.monupd","sha256":"{}","size":10}}]{extra}}}"#,
            "ab".repeat(32)
        ).into_bytes()
    }

    #[test]
    fn release_selection_uses_newest_published_testnet_preview_only() {
        let releases = br#"[
            {"tag_name":"v0.1.0-testnet-preview.3","draft":false,"prerelease":true},
            {"tag_name":"v0.1.0-testnet-preview.9","draft":true,"prerelease":true},
            {"tag_name":"v9.0.0","draft":false,"prerelease":false},
            {"tag_name":"v0.1.0-testnet-preview.2","draft":false,"prerelease":true}
        ]"#;
        assert_eq!(
            select_latest_testnet_release_tag(releases),
            Ok("v0.1.0-testnet-preview.3".into())
        );
    }

    #[test]
    fn release_selection_rejects_untrusted_or_noncanonical_tags() {
        for releases in [
            br#"[{"tag_name":"../latest","draft":false,"prerelease":true}]"#.as_slice(),
            br#"[{"tag_name":"v0.1.0-testnet-preview.01","draft":false,"prerelease":true}]"#
                .as_slice(),
            br#"[{"tag_name":"v0.1.0-testnet-preview.2+build","draft":false,"prerelease":true}]"#
                .as_slice(),
            br#"[{"tag_name":"v0.1.0-testnet-preview.2","draft":false,"prerelease":false}]"#
                .as_slice(),
            b"not json".as_slice(),
        ] {
            assert!(select_latest_testnet_release_tag(releases).is_err());
        }
    }

    #[test]
    fn accepts_only_fresh_signed_manifest_for_exact_platform_asset() {
        let raw = manifest("", 2000);
        let (key, signature) = signed(&raw);
        let update = verify_manifest(
            &raw,
            &signature,
            key.verifying_key().to_bytes(),
            "windows-x86_64",
            1500,
        )
        .unwrap();
        assert_eq!(update.version, "0.2.0");
        assert_eq!(update.size, 10);
        assert_eq!(
            update.asset_name,
            "monario-testnet-update-windows-x86_64.monupd"
        );
    }

    #[test]
    fn rejects_a_manifest_for_another_network_channel() {
        let raw = String::from_utf8(manifest("", 2000))
            .unwrap()
            .replace("testnet", "mainnet")
            .into_bytes();
        let (key, signature) = signed(&raw);
        assert_eq!(
            verify_manifest(
                &raw,
                &signature,
                key.verifying_key().to_bytes(),
                "windows-x86_64",
                1500
            ),
            Err(UpdateError::InvalidManifest)
        );
    }

    #[test]
    fn rejects_tampering_wrong_key_bad_hex_expired_and_oversized_metadata() {
        let raw = manifest("", 2000);
        let (key, signature) = signed(&raw);
        assert_eq!(
            verify_manifest(&raw, &signature, [8; 32], "windows-x86_64", 1500),
            Err(UpdateError::InvalidSignature)
        );
        let mut changed = raw.clone();
        changed[20] ^= 1;
        assert_eq!(
            verify_manifest(
                &changed,
                &signature,
                key.verifying_key().to_bytes(),
                "windows-x86_64",
                1500
            ),
            Err(UpdateError::InvalidSignature)
        );
        assert_eq!(
            verify_manifest(
                &raw,
                b"00",
                key.verifying_key().to_bytes(),
                "windows-x86_64",
                1500
            ),
            Err(UpdateError::InvalidSignature)
        );
        let expired = manifest("", 1400);
        let (expired_key, expired_sig) = signed(&expired);
        assert_eq!(
            verify_manifest(
                &expired,
                &expired_sig,
                expired_key.verifying_key().to_bytes(),
                "windows-x86_64",
                1500
            ),
            Err(UpdateError::ExpiredManifest)
        );
        assert_eq!(
            verify_manifest(
                &vec![0; MAX_MANIFEST_BYTES as usize + 1],
                &signature,
                key.verifying_key().to_bytes(),
                "windows-x86_64",
                1500
            ),
            Err(UpdateError::InvalidManifest)
        );
    }

    #[test]
    fn rejects_asset_path_injection_duplicate_platforms_bad_digest_and_unavailable_platform() {
        let key = SigningKey::from_bytes(&[9; 32]);
        for (extra, expected) in [
            (
                r#",{"platform":"linux-x86_64","name":"../payload","sha256":"" ,"size":1}"#,
                UpdateError::InvalidManifest,
            ),
            (
                r#",{"platform":"windows-x86_64","name":"monario-testnet-update-windows-x86_64.monupd","sha256":"abababababababababababababababababababababababababababababababab","size":1}"#,
                UpdateError::InvalidManifest,
            ),
        ] {
            let raw = manifest(extra, 2000);
            let signature = key
                .sign(&raw)
                .to_bytes()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
                .into_bytes();
            assert_eq!(
                verify_manifest(
                    &raw,
                    &signature,
                    key.verifying_key().to_bytes(),
                    "windows-x86_64",
                    1500
                ),
                Err(expected)
            );
        }
        let raw = manifest("", 2000);
        let signature = key
            .sign(&raw)
            .to_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
            .into_bytes();
        assert_eq!(
            verify_manifest(
                &raw,
                &signature,
                key.verifying_key().to_bytes(),
                "unsupported",
                1500
            ),
            Err(UpdateError::NoPlatformPackage)
        );
    }

    #[test]
    fn release_redirects_are_https_and_host_pinned() {
        assert!(trusted_redirect(
            "https://release-assets.githubusercontent.com/package?token=x"
        ));
        for url in [
            "http://release-assets.githubusercontent.com/package",
            "https://evil.example/package",
            "https://github.com.evil.example/package",
            "https://user@github.com/package",
            "https://github.com:444/package",
            "//github.com/package",
        ] {
            assert!(!trusted_redirect(url), "accepted {url}");
        }
    }

    #[test]
    fn rejects_download_bytes_that_do_not_match_the_signed_digest_or_size() {
        let update = VerifiedUpdate {
            version: "0.2.0".into(),
            asset_name: "monario-testnet-update-windows-x86_64.monupd".into(),
            sha256: Sha256::digest(b"signed package").into(),
            size: 14,
            release_tag: "v0.1.0-testnet-preview.3".into(),
            manifest: Vec::new(),
            signature: Vec::new(),
        };
        let valid_digest: [u8; 32] = Sha256::digest(b"signed package").into();
        let invalid_digest: [u8; 32] = Sha256::digest(b"tampered package").into();
        assert!(verify_package_digest(&update, 14, &valid_digest));
        assert!(!verify_package_digest(&update, 16, &invalid_digest));
    }

    #[test]
    fn extracts_only_the_four_hashed_flat_executables() {
        let names = update_names();
        let contents = [b"gui".as_slice(), b"wallet", b"node", b"launcher"];
        let entries = names
            .iter()
            .zip(contents.iter())
            .map(|(name, data)| (*name, *data))
            .collect::<Vec<_>>();
        let bytes = bundle(&entries);
        let directory = tempfile::tempdir().unwrap();
        extract_bundle(&mut bytes.as_slice(), directory.path(), "0.2.0").unwrap();
        for (name, data) in entries {
            assert_eq!(fs::read(directory.path().join(name)).unwrap(), data);
        }
    }

    #[test]
    fn rejects_bundle_traversal_duplicates_bad_hash_truncation_and_trailing_data() {
        let names = update_names();
        let contents = [b"gui".as_slice(), b"wallet", b"node", b"launcher"];
        let valid_entries = names
            .iter()
            .zip(contents.iter())
            .map(|(name, data)| (*name, *data))
            .collect::<Vec<_>>();
        let mut traversal = valid_entries.clone();
        traversal[0] = ("../monario-wallet-gui.exe", b"gui");
        let mut duplicate = valid_entries.clone();
        duplicate[1] = duplicate[0];
        for bytes in [bundle(&traversal), bundle(&duplicate)] {
            let directory = tempfile::tempdir().unwrap();
            assert!(extract_bundle(&mut bytes.as_slice(), directory.path(), "0.2.0").is_err());
        }

        let mut bad_hash = bundle(&valid_entries);
        let hash_start = 8 + 2 + 5 + 2 + 2 + 8;
        bad_hash[hash_start] ^= 1;
        let mut trailing = bundle(&valid_entries);
        trailing.push(0);
        let valid = bundle(&valid_entries);
        let truncated = &valid[..valid.len() - 1];
        for bytes in [bad_hash, trailing, truncated.to_vec()] {
            let directory = tempfile::tempdir().unwrap();
            assert!(extract_bundle(&mut bytes.as_slice(), directory.path(), "0.2.0").is_err());
        }
    }

    #[test]
    fn rejects_a_bundle_whose_embedded_version_differs_from_the_signed_manifest() {
        let names = update_names();
        let contents = [b"gui".as_slice(), b"wallet", b"node", b"launcher"];
        let entries = names
            .iter()
            .zip(contents.iter())
            .map(|(name, data)| (*name, *data))
            .collect::<Vec<_>>();
        let directory = tempfile::tempdir().unwrap();
        let bytes = bundle(&entries);
        assert_eq!(
            extract_bundle(&mut bytes.as_slice(), directory.path(), "0.3.0"),
            Err(UpdateError::PackageMismatch)
        );
    }

    #[test]
    fn versioned_stage_is_atomic_and_retains_the_signed_receipt() {
        let names = update_names();
        let contents = [b"gui".as_slice(), b"wallet", b"node", b"launcher"];
        let entries = names
            .iter()
            .zip(contents.iter())
            .map(|(name, data)| (*name, *data))
            .collect::<Vec<_>>();
        let bytes = bundle(&entries);
        let root = tempfile::tempdir().unwrap();
        let update = VerifiedUpdate {
            version: "0.2.0".into(),
            asset_name: "fixture.monupd".into(),
            sha256: Sha256::digest(&bytes).into(),
            size: bytes.len() as u64,
            release_tag: "v0.1.0-testnet-preview.3".into(),
            manifest: b"signed manifest".to_vec(),
            signature: b"signed manifest signature".to_vec(),
        };
        let staged = stage_bundle(&mut bytes.as_slice(), root.path(), &update).unwrap();
        assert_eq!(staged.version, "0.2.0");
        assert_eq!(
            fs::read(staged.version_dir.join("update-manifest.json")).unwrap(),
            b"signed manifest"
        );
        assert_eq!(
            fs::read(staged.version_dir.join("update-manifest.sig")).unwrap(),
            b"signed manifest signature"
        );
        assert_eq!(fs::read(staged.executable).unwrap(), b"gui");
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(staged.version_dir.join(".failed"))
            .unwrap();
        let retry = stage_bundle(&mut bytes.as_slice(), root.path(), &update).unwrap();
        assert_ne!(staged.version_dir, retry.version_dir);
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 2);
        assert_eq!(fs::read(retry.executable).unwrap(), b"gui");
    }

    #[test]
    fn failed_stage_removes_partial_files_and_does_not_publish_a_version() {
        let names = update_names();
        let contents = [b"gui".as_slice(), b"wallet", b"node", b"launcher"];
        let entries = names
            .iter()
            .zip(contents.iter())
            .map(|(name, data)| (*name, *data))
            .collect::<Vec<_>>();
        let mut bytes = bundle(&entries);
        let first_payload = 8 + 2 + 5 + 2 + 2 + 8 + 32 + names[0].len();
        bytes[first_payload] ^= 1;
        let root = tempfile::tempdir().unwrap();
        let update = VerifiedUpdate {
            version: "0.2.0".into(),
            asset_name: "fixture.monupd".into(),
            sha256: Sha256::digest(&bytes).into(),
            size: bytes.len() as u64,
            release_tag: "v0.1.0-testnet-preview.3".into(),
            manifest: Vec::new(),
            signature: Vec::new(),
        };
        assert_eq!(
            stage_bundle(&mut bytes.as_slice(), root.path(), &update),
            Err(UpdateError::PackageMismatch)
        );
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
    }

    #[test]
    fn startup_selects_only_the_newest_nonfailed_version_and_keeps_rollback() {
        let root = tempfile::tempdir().unwrap();
        for directory_name in [
            "0.2.0+0123456789abcdef.r0000",
            "0.2.0+0123456789abcdef.r0001",
            "0.3.0+0123456789abcdef.r0000",
        ] {
            let directory = root.path().join(directory_name);
            fs::create_dir(&directory).unwrap();
            File::create(directory.join(gui_executable_name())).unwrap();
            let version = if directory_name.starts_with("0.3.0") {
                "0.3.0"
            } else {
                "0.2.0"
            };
            fs::write(directory.join(".version"), version).unwrap();
        }
        File::create(
            root.path()
                .join("0.3.0+0123456789abcdef.r0000")
                .join(".failed"),
        )
        .unwrap();

        let current = semver::Version::parse("0.1.0").unwrap();
        let (_, directory, _) = newest_staged(root.path(), Some(&current)).unwrap();
        assert_eq!(
            directory.file_name().unwrap(),
            "0.2.0+0123456789abcdef.r0001"
        );
        let installed = semver::Version::parse("0.2.0").unwrap();
        assert!(newest_staged(root.path(), Some(&installed)).is_none());
    }

    #[test]
    fn update_directory_is_jailed_to_its_per_user_base() {
        let base = tempfile::tempdir().unwrap();
        let versions = base.path().join("Monario").join("Wallet").join("versions");
        fs::create_dir_all(&versions).unwrap();
        assert_eq!(
            validate_versions_directory(&versions).unwrap(),
            fs::canonicalize(&versions).unwrap()
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tempfile::tempdir().unwrap();
            let linked_base = tempfile::tempdir().unwrap();
            let linked_versions = linked_base
                .path()
                .join("Monario")
                .join("Wallet")
                .join("versions");
            fs::create_dir_all(linked_versions.parent().unwrap()).unwrap();
            symlink(outside.path(), &linked_versions).unwrap();
            assert_eq!(
                validate_versions_directory(&linked_versions),
                Err(UpdateError::Install)
            );

            let guarded_base = tempfile::tempdir().unwrap();
            let outside_target = tempfile::tempdir().unwrap();
            let guarded_versions = guarded_base
                .path()
                .join("Monario")
                .join("Wallet")
                .join("versions");
            fs::create_dir_all(guarded_versions.parent().unwrap()).unwrap();
            symlink(outside_target.path(), &guarded_versions).unwrap();
            assert_eq!(
                prepare_versions_directory(&guarded_versions),
                Err(UpdateError::Install)
            );
            assert_eq!(fs::read_dir(outside_target.path()).unwrap().count(), 0);
        }
    }
}
