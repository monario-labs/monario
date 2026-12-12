//! Rebuild a scoped, confirmed balance from an independently pinned local chain.
use super::*;
use monario_chain::storage::{DurableChain, StorageError, TrustedCheckpoint};
use monario_v6::V6Verifier;
use monario_wallet_scan::{Limits, Scanner, WatchAccount};
use std::{
    fs::File,
    time::{SystemTime, UNIX_EPOCH},
};

#[path = "balance_manifest.rs"]
pub(super) mod manifest;

/// Keep "the node evicted what this wallet needs" distinguishable from a generic
/// scan failure so operators get an actionable message.
pub(super) fn scan_error(error: monario_wallet_scan::Error) -> Error {
    match error {
        monario_wallet_scan::Error::SourceHistory => Error::ScanHistory,
        _ => Error::Scan,
    }
}

#[derive(Clone)]
pub(super) struct Options {
    directory: PathBuf,
    manifest: String,
    pub(super) profile: [u8; 32],
    pub(super) external: u32,
    pub(super) internal: u32,
    blocks: usize,
    pub(super) checkpoint: Option<[u8; 32]>,
    rescan: bool,
    with_inputs: bool,
}
impl Options {
    /// Validated public service status needs a chain, not a wallet scan window.
    pub(super) fn service_status(options: &mut BTreeMap<String, OsString>) -> Result<Self, Error> {
        let directory = PathBuf::from(
            options
                .remove("--chain-directory")
                .ok_or(Error::Arguments)?,
        );
        if directory.as_os_str().is_empty() {
            return Err(Error::Arguments);
        }
        Ok(Self {
            directory,
            manifest: filename(&text(options.remove("--manifest"))?)?,
            profile: hash(&text(options.remove("--profile"))?)?,
            checkpoint: options
                .remove("--checkpoint")
                .map(|s| hash(&text(Some(s))?))
                .transpose()?,
            external: 1,
            internal: 0,
            blocks: 1,
            rescan: false,
            with_inputs: false,
        })
    }
    pub(super) fn parse(options: &mut BTreeMap<String, OsString>) -> Result<Self, Error> {
        let directory = PathBuf::from(
            options
                .remove("--chain-directory")
                .ok_or(Error::Arguments)?,
        );
        if directory.as_os_str().is_empty() {
            return Err(Error::Arguments);
        }
        let manifest = filename(&text(options.remove("--manifest"))?)?;
        let profile = hash(&text(options.remove("--profile"))?)?;
        let checkpoint = options
            .remove("--checkpoint")
            .map(|s| hash(&text(Some(s))?))
            .transpose()?;
        let rescan = options.remove("--rescan").is_some();
        let with_inputs = options.remove("--with-inputs").is_some();
        let external = number(&text(options.remove("--external"))?)?;
        let internal = number(&text(options.remove("--internal"))?)?;
        let blocks = options
            .remove("--max-blocks")
            .map(|s| number(&text(Some(s))?))
            .transpose()?
            .unwrap_or(100_000);
        if external > 10_000
            || internal > 10_000
            || external + internal == 0
            || !(1..=10_000_000).contains(&blocks)
        {
            return Err(Error::Arguments);
        }
        Ok(Self {
            directory,
            manifest,
            profile,
            external: external as u32,
            internal: internal as u32,
            blocks: blocks as usize,
            checkpoint,
            rescan,
            with_inputs,
        })
    }
}
pub(super) fn hash(value: &str) -> Result<[u8; 32], Error> {
    if value.len() != 64 {
        return Err(Error::Arguments);
    }
    let mut out = [0; 32];
    // Reuse the strict lowercase hexadecimal parser for each half.
    let left = value.get(..32).ok_or(Error::Arguments)?;
    let right = value.get(32..).ok_or(Error::Arguments)?;
    out[..16].copy_from_slice(&id(left)?);
    out[16..].copy_from_slice(&id(right)?);
    Ok(out)
}
pub(super) fn filename(value: &str) -> Result<String, Error> {
    if value.len() > 64 || value.starts_with('.') || value.ends_with('.') || value.contains("..") {
        return Err(Error::Arguments);
    }
    for part in value.split('.') {
        name(part)?;
    }
    Ok(value.to_owned())
}
pub(super) fn regular(path: &Path) -> Result<(), Error> {
    let meta = fs::symlink_metadata(path).map_err(|_| Error::Scan)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(Error::Scan);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(Error::Scan);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            return Err(Error::Scan);
        }
    }
    Ok(())
}
pub(super) fn execute(
    store: &WalletStore,
    account: u32,
    options: Options,
) -> Result<BalanceOutput, Error> {
    #[cfg(feature = "pq-shielded-testnet")]
    if selected_consensus(&options)? == monario_node::cli::manifest::Consensus::PqTestnetShieldedV5
    {
        if options.with_inputs {
            return Err(Error::Configuration);
        }
        let verifier =
            monario_node::pq_pool::Verifier::shielded(options.profile).map_err(|_| Error::Scan)?;
        let source = open_profile(
            &options,
            monario_node::cli::manifest::Consensus::PqTestnetShieldedV5,
            verifier,
        )?;
        use sha2::{Digest, Sha256};
        let chain = source.chain().map_err(|_| Error::Scan)?;
        let checkpoint = store.checkpoint().map_err(storage)?;
        let progress = store
            .account_progress()
            .map_err(storage)?
            .get(&account)
            .copied()
            .unwrap_or_default();
        let external = options
            .external
            .max(u32::try_from(progress.pq_external).map_err(|_| Error::Scan)?);
        let internal = options
            .internal
            .max(u32::try_from(progress.pq_internal).map_err(|_| Error::Scan)?);
        let context = Sha256::new()
            .chain_update(b"Monario/v5/balance-cache/v2")
            .chain_update(options.profile)
            .chain_update(chain.tip())
            .chain_update(checkpoint.revision.to_be_bytes())
            .chain_update(account.to_be_bytes())
            .chain_update(external.to_be_bytes())
            .chain_update(internal.to_be_bytes())
            .finalize()
            .into();
        if !options.rescan
            && let Ok(Some(bytes)) = store.load_scan_cache(context)
            && let Ok(cached) = serde_json::from_slice::<CachedBalance>(&bytes)
        {
            return Ok(BalanceOutput {
                checkpoint: receipt(checkpoint, store.recovery_required().map_err(storage)?),
                account,
                transparent_external_count: cached.external,
                transparent_internal_count: cached.internal,
                validation_profile: hex(&options.profile),
                validated_tip: hex(&chain.tip()),
                height: chain.height().to_string(),
                complete_to_local_tip: true,
                units: "atoms",
                confirmed_transparent_atoms: cached.transparent.to_string(),
                confirmed_private_atoms: cached.private.to_string(),
                immature_coinbase_atoms: cached.immature.to_string(),
                pending_reservations: store
                    .reservations()
                    .map_err(storage)?
                    .values()
                    .filter(|r| r.profile == options.profile)
                    .count(),
                excludes_pending: true,
                chain_checkpoint: options.checkpoint.map(|v| hex(&v)),
                full_chain_replay: false,
                receipt_limit: RECEIPT_LIMIT,
                receipt_count: cached.receipts.len(),
                receipts: cached.receipts,
                inputs: None,
            });
        }
        let mut output = pq_output(store, account, &options, &source, false)?;
        let (history, origins) =
            monario_node::pq_pool::scan_indexed(&source).map_err(|_| Error::Scan)?;
        let seed = store.expose_seed().map_err(storage)?;
        let network = store.checkpoint().map_err(storage)?.network;
        let mut notes = history
            .account_notes(seed, network, options.profile, account, external, internal)
            .map_err(|_| Error::Scan)?;
        output.confirmed_private_atoms = notes
            .iter()
            .try_fold(0u64, |sum, (_, value)| {
                sum.checked_add(*value).ok_or(Error::Scan)
            })?
            .to_string();
        notes.sort_unstable_by_key(|(position, _)| std::cmp::Reverse(*position));
        for (position, value) in notes.into_iter().take(RECEIPT_LIMIT) {
            let (height, transaction) = origins.get(position as usize).ok_or(Error::Scan)?;
            output.receipts.push(serde_json::json!({
                "kind":"shielded","amount_atoms":value.to_string(),"transaction":hex(transaction),
                "height":height.to_string(),"confirmations":(chain.height()-height+1).to_string()
            }));
        }
        output.receipts.sort_by_cached_key(|v| {
            std::cmp::Reverse(
                v["height"]
                    .as_str()
                    .and_then(|h| h.parse::<u64>().ok())
                    .unwrap_or_default(),
            )
        });
        output.receipts.truncate(RECEIPT_LIMIT);
        output.receipt_count = output.receipts.len();
        let bytes = zeroize::Zeroizing::new(
            serde_json::to_vec(&CachedBalance {
                external: output.transparent_external_count,
                internal: output.transparent_internal_count,
                private: output
                    .confirmed_private_atoms
                    .parse()
                    .map_err(|_| Error::Scan)?,
                transparent: output
                    .confirmed_transparent_atoms
                    .parse()
                    .map_err(|_| Error::Scan)?,
                immature: output
                    .immature_coinbase_atoms
                    .parse()
                    .map_err(|_| Error::Scan)?,
                receipts: output.receipts.clone(),
            })
            .map_err(|_| Error::Scan)?,
        );
        store.save_scan_cache(context, &bytes).map_err(storage)?;
        return Ok(output);
    }
    #[cfg(feature = "pq-testnet")]
    if selected_consensus(&options)?
        == monario_node::cli::manifest::Consensus::PqTestnetTransparentV2
    {
        return execute_pq(store, account, &options);
    }
    let source = open(&options)?;
    scan(store, account, &options, &source)
}

#[cfg(feature = "pq-testnet")]
pub(super) fn selected_consensus(
    options: &Options,
) -> Result<monario_node::cli::manifest::Consensus, Error> {
    directory(&options.directory)?;
    let root = options.directory.canonicalize().map_err(|_| Error::Scan)?;
    let manifest_path = root.join(&options.manifest);
    regular(&manifest_path)?;
    let mut bytes = Vec::new();
    File::open(manifest_path)
        .map_err(|_| Error::Scan)?
        .take(16_385)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Scan)?;
    let manifest =
        monario_node::cli::manifest::parse(&bytes, options.profile).map_err(|_| Error::Scan)?;
    Ok(manifest.consensus)
}

#[cfg(feature = "pq-testnet")]
fn execute_pq(
    store: &WalletStore,
    account: u32,
    options: &Options,
) -> Result<BalanceOutput, Error> {
    if options.with_inputs {
        return Err(Error::Configuration);
    }
    let source = open_pq(options)?;
    pq_output(store, account, options, &source, true)
}

#[cfg(feature = "pq-testnet")]
fn pq_output(
    store: &WalletStore,
    account: u32,
    options: &Options,
    source: &DurableChain<impl monario_chain::transactions::TransactionVerifier>,
    cache: bool,
) -> Result<BalanceOutput, Error> {
    let (scanner, external, internal, full_chain_replay) =
        prepare_profile(store, account, options, source, false, cache)?;
    let balance = scanner.balance(source, account).map_err(scan_error)?;
    let chain = source.chain().map_err(|_| Error::Scan)?;
    let mut receipts = Vec::new();
    for (outpoint, owned) in scanner.unspent_coins(source).map_err(scan_error)? {
        if owned.account != account || owned.coin.value.atoms() == 0 {
            continue;
        }
        receipts.push(serde_json::json!({
            "kind": "transparent",
            "amount_atoms": owned.coin.value.atoms().to_string(),
            "transaction": hex(&outpoint.transaction),
            "output_index": outpoint.index.to_string(),
            "created_height": owned.coin.created_height.to_string(),
            "height": owned.coin.created_height.to_string(),
            "confirmations": (chain.height()-owned.coin.created_height+1).to_string(),
            "coinbase": owned.coin.coinbase,
        }));
        if receipts.len() == RECEIPT_LIMIT {
            break;
        }
    }
    Ok(BalanceOutput {
        checkpoint: receipt(
            store.checkpoint().map_err(storage)?,
            store.recovery_required().map_err(storage)?,
        ),
        account,
        transparent_external_count: external,
        transparent_internal_count: internal,
        validation_profile: hex(&options.profile),
        validated_tip: hex(&chain.tip()),
        height: chain.height().to_string(),
        complete_to_local_tip: true,
        units: "atoms",
        confirmed_transparent_atoms: balance.spendable.atoms().to_string(),
        immature_coinbase_atoms: balance.immature_coinbase.atoms().to_string(),
        confirmed_private_atoms: "0".to_owned(),
        pending_reservations: store
            .reservations()
            .map_err(storage)?
            .values()
            .filter(|reservation| reservation.profile == options.profile)
            .count(),
        excludes_pending: true,
        chain_checkpoint: options.checkpoint.map(|value| hex(&value)),
        full_chain_replay,
        receipt_limit: RECEIPT_LIMIT,
        receipt_count: receipts.len(),
        receipts,
        inputs: None,
    })
}

#[cfg(feature = "pq-testnet")]
pub(super) fn prepare_profile(
    store: &WalletStore,
    account: u32,
    options: &Options,
    source: &DurableChain<impl monario_chain::transactions::TransactionVerifier>,
    include_next_change: bool,
    cache: bool,
) -> Result<(monario_wallet_scan::pq::Scanner, u32, u32, bool), Error> {
    let checkpoint = store.checkpoint().map_err(storage)?;
    if checkpoint.network == Network::Main {
        return Err(Error::Scan);
    }
    let progress = store
        .account_progress()
        .map_err(storage)?
        .get(&account)
        .copied()
        .unwrap_or_default();
    let external = u32::try_from(progress.pq_external)
        .ok()
        .filter(|count| *count <= 10_000)
        .ok_or(Error::Scan)?
        .max(1);
    let internal = u32::try_from(progress.pq_internal)
        .ok()
        .filter(|count| *count <= 10_000)
        .ok_or(Error::Scan)?;
    let watched_internal = internal
        .checked_add(if include_next_change { 1 } else { 0 })
        .filter(|count| *count <= 10_000)
        .ok_or(Error::Scan)?;
    let watch = monario_wallet_scan::pq::WatchAccount::from_seed(
        store.expose_seed().map_err(storage)?,
        checkpoint.network,
        options.profile,
        account,
        external,
        watched_internal,
    )
    .map_err(|_| Error::Scan)?;
    let mut scanner = monario_wallet_scan::pq::Scanner::new(
        source,
        checkpoint.network,
        vec![watch],
        Limits {
            accounts: 1,
            transparent_addresses: 20_000,
            unspent_coins: 100_000,
            unspent_notes: 1,
        },
    )
    .map_err(|_| Error::Scan)?;
    let cache_restored =
        cache && !options.rescan && scanner.restore_cache(store, source).unwrap_or(false);
    let progress = scanner.sync(source, options.blocks).map_err(scan_error)?;
    if !progress.complete {
        return Err(Error::Scan);
    }
    if cache {
        scanner.save_cache(store, source).map_err(scan_error)?;
    }
    Ok((
        scanner,
        external,
        internal,
        options.rescan || !cache_restored || progress.restarted,
    ))
}

#[cfg(feature = "pq-testnet")]
pub(super) fn open_pq(
    options: &Options,
) -> Result<DurableChain<monario_pq_consensus::transaction_auth::TestnetVerifier>, Error> {
    let verifier = monario_pq_consensus::transaction_auth::TestnetVerifier::new(options.profile)
        .map_err(|_| Error::Scan)?;
    open_profile(
        options,
        monario_node::cli::manifest::Consensus::PqTestnetTransparentV2,
        verifier,
    )
}

#[cfg(feature = "pq-testnet")]
pub(super) fn open_profile<V: monario_chain::transactions::TransactionVerifier>(
    options: &Options,
    expected: monario_node::cli::manifest::Consensus,
    verifier: V,
) -> Result<DurableChain<V>, Error> {
    directory(&options.directory)?;
    let root = options.directory.canonicalize().map_err(|_| Error::Scan)?;
    let manifest_path = root.join(&options.manifest);
    regular(&manifest_path)?;
    let mut bytes = Vec::new();
    File::open(manifest_path)
        .map_err(|_| Error::Scan)?
        .take(16_385)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Scan)?;
    let manifest =
        monario_node::cli::manifest::parse(&bytes, options.profile).map_err(|_| Error::Scan)?;
    if manifest.consensus != expected {
        return Err(Error::Scan);
    }
    let path = root.join(manifest.file);
    regular(&path)?;
    for suffix in ["-wal", "-shm", "-journal"] {
        let side = path.with_file_name(format!(
            "{}{suffix}",
            path.file_name()
                .and_then(|name| name.to_str())
                .ok_or(Error::Scan)?
        ));
        match fs::symlink_metadata(&side) {
            Ok(_) => regular(&side)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(Error::Scan),
        }
    }
    let probe = rusqlite::Connection::open_with_flags(
        &path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|_| Error::Scan)?;
    let app: i64 = probe
        .query_row("PRAGMA application_id", [], |row| row.get(0))
        .map_err(|_| Error::Scan)?;
    let version: i64 = probe
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|_| Error::Scan)?;
    if app != 0x4d4f4e31 || version != 1 {
        return Err(Error::Scan);
    }
    let singleton: i64 = probe
        .query_row(
            "SELECT singleton FROM metadata WHERE singleton=1",
            [],
            |row| row.get(0),
        )
        .map_err(|_| Error::Scan)?;
    if singleton != 1 {
        return Err(Error::Scan);
    }
    drop(probe);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Scan)?
        .as_secs();

    let opened = if let Some(commitment) = options.checkpoint {
        DurableChain::open_read_only_with_checkpoint(
            &path,
            manifest.config,
            manifest.root,
            verifier,
            now,
            TrustedCheckpoint::from_commitment(commitment),
            monario_node::cli::STATE_CHECKPOINT_LIMITS,
        )
    } else {
        DurableChain::open_read_only(&path, manifest.config, manifest.root, verifier, now)
    };
    opened.map_err(|error| match error {
        StorageError::Busy => Error::ScanBusy,
        _ => Error::Scan,
    })
}
pub(super) fn open(options: &Options) -> Result<DurableChain<V6Verifier>, Error> {
    // The directory and its ancestors must be protected from hostile replacement,
    // as for the node CLI. Never open a missing/foreign database through the
    // create-capable durable-chain API.
    directory(&options.directory)?;
    let root = options.directory.canonicalize().map_err(|_| Error::Scan)?;
    let path = root.join(&options.manifest);
    regular(&path)?;
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|_| Error::Scan)?
        .take(16_385)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Scan)?;
    let manifest = manifest::parse(&bytes, options.profile)?;
    let path = root.join(manifest.file);
    regular(&path)?;
    for suffix in ["-wal", "-shm", "-journal"] {
        let side = path.with_file_name(format!(
            "{}{suffix}",
            path.file_name()
                .and_then(|n| n.to_str())
                .ok_or(Error::Scan)?
        ));
        match fs::symlink_metadata(&side) {
            Ok(_) => regular(&side)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(Error::Scan),
        }
    }
    let probe = rusqlite::Connection::open_with_flags(
        &path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|_| Error::Scan)?;
    let app: i64 = probe
        .query_row("PRAGMA application_id", [], |r| r.get(0))
        .map_err(|_| Error::Scan)?;
    let version: i64 = probe
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(|_| Error::Scan)?;
    if app != 0x4d4f4e31 || version != 1 {
        return Err(Error::Scan);
    }
    let singleton: i64 = probe
        .query_row(
            "SELECT singleton FROM metadata WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .map_err(|_| Error::Scan)?;
    if singleton != 1 {
        return Err(Error::Scan);
    }
    drop(probe);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Scan)?
        .as_secs();
    let opened = if let Some(commitment) = options.checkpoint {
        DurableChain::open_read_only_with_checkpoint(
            &path,
            manifest.config,
            manifest.root,
            V6Verifier,
            now,
            TrustedCheckpoint::from_commitment(commitment),
            monario_node::cli::STATE_CHECKPOINT_LIMITS,
        )
    } else {
        DurableChain::open_read_only(&path, manifest.config, manifest.root, V6Verifier, now)
    };
    opened.map_err(|error| match error {
        StorageError::Busy => Error::ScanBusy,
        _ => Error::Scan,
    })
}

#[cfg(feature = "pq-shielded-testnet")]
#[derive(Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CachedBalance {
    external: u32,
    internal: u32,
    private: u64,
    transparent: u64,
    immature: u64,
    receipts: Vec<serde_json::Value>,
}

#[derive(Serialize)]
pub(super) struct BalanceOutput {
    checkpoint: Receipt,
    account: u32,
    transparent_external_count: u32,
    transparent_internal_count: u32,
    validation_profile: String,
    validated_tip: String,
    height: String,
    complete_to_local_tip: bool,
    units: &'static str,
    confirmed_transparent_atoms: String,
    immature_coinbase_atoms: String,
    confirmed_private_atoms: String,
    pending_reservations: usize,
    excludes_pending: bool,
    chain_checkpoint: Option<String>,
    full_chain_replay: bool,
    receipt_limit: usize,
    receipt_count: usize,
    receipts: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    inputs: Option<serde_json::Value>,
}
fn scan(
    store: &WalletStore,
    account: u32,
    options: &Options,
    source: &DurableChain<V6Verifier>,
) -> Result<BalanceOutput, Error> {
    let scanner = prepare(store, account, options, source)?;
    let chain = source.chain().map_err(|_| Error::Scan)?;
    let balance = scanner.balance(source, account).map_err(|_| Error::Scan)?;
    let receipts = receipt_entries(&scanner, source, account, chain.height())?;
    let inputs = if options.with_inputs {
        Some(crate::transactions::inputs(
            store, source, &scanner, account,
        )?)
    } else {
        None
    };
    Ok(BalanceOutput {
        checkpoint: receipt(
            store.checkpoint().map_err(storage)?,
            store.recovery_required().map_err(storage)?,
        ),
        account,
        transparent_external_count: options.external,
        transparent_internal_count: options.internal,
        validation_profile: hex(&options.profile),
        validated_tip: hex(&chain.tip()),
        height: chain.height().to_string(),
        complete_to_local_tip: true,
        units: "atoms",
        confirmed_transparent_atoms: balance.transparent.atoms().to_string(),
        immature_coinbase_atoms: balance.immature_coinbase.atoms().to_string(),
        confirmed_private_atoms: balance.private.atoms().to_string(),
        pending_reservations: store
            .reservations()
            .map_err(storage)?
            .values()
            .filter(|r| r.profile == options.profile)
            .count(),
        excludes_pending: true,
        chain_checkpoint: options.checkpoint.map(|c| hex(&c)),
        full_chain_replay: options.checkpoint.is_none(),
        receipt_limit: RECEIPT_LIMIT,
        receipt_count: receipts.len(),
        receipts,
        inputs,
    })
}

/// Confirmed incoming outputs from the same validated projection used for
/// balance and spend selection. This is a current view, not complete history:
/// spent outputs leave the projection. Shielded entries never expose a sender.
pub(super) const RECEIPT_LIMIT: usize = 50;

pub(super) fn receipt_entries(
    scanner: &Scanner,
    source: &DurableChain<V6Verifier>,
    account: u32,
    height: u64,
) -> Result<Vec<serde_json::Value>, Error> {
    let mut receipts = Vec::new();
    for (outpoint, (owner, coin)) in scanner.unspent_coins(source).map_err(|_| Error::Scan)? {
        if *owner != account || coin.value.atoms() == 0 {
            continue;
        }
        receipts.push(serde_json::json!({
            "kind": "transparent",
            "amount_atoms": coin.value.atoms().to_string(),
            "transaction": hex(&outpoint.transaction),
            "output_index": outpoint.index,
            "height": coin.created_height.to_string(),
            "confirmations": height
                .saturating_sub(coin.created_height)
                .saturating_add(1)
                .to_string(),
        }));
    }
    for note in scanner
        .unspent_notes(source)
        .map_err(|_| Error::Scan)?
        .values()
        .filter(|note| note.account() == account)
    {
        let amount = note.expose_note().value().inner();
        if amount == 0 {
            continue;
        }
        let mut value = serde_json::json!({
            "kind": "shielded",
            "amount_atoms": amount.to_string(),
            "transaction": hex(&note.transaction()),
            "height": note.created_height().to_string(),
            "confirmations": height
                .saturating_sub(note.created_height())
                .saturating_add(1)
                .to_string(),
        });
        if let Some(memo) = note.memo()
            && let Some(text) = memo_text(memo)
        {
            value["memo"] = serde_json::json!(text.as_str());
        }
        receipts.push(value);
    }
    receipts.sort_by(|left, right| {
        let height = |value: &serde_json::Value| {
            value["height"]
                .as_str()
                .and_then(|height| height.parse::<u64>().ok())
                .unwrap_or(0)
        };
        let transaction = |value: &serde_json::Value| {
            value["transaction"].as_str().unwrap_or_default().to_owned()
        };
        height(right)
            .cmp(&height(left))
            .then_with(|| transaction(right).cmp(&transaction(left)))
            .then_with(|| {
                right["output_index"]
                    .as_u64()
                    .cmp(&left["output_index"].as_u64())
            })
            .then_with(|| right["kind"].as_str().cmp(&left["kind"].as_str()))
    });
    receipts.truncate(RECEIPT_LIMIT);
    Ok(receipts)
}

/// Render a memo only when it is bounded, printable and valid UTF-8. Shielded
/// sender identity is never inferred. The temporary decoded buffer is zeroized
/// on drop and the text is never logged.
fn memo_text(memo: &[u8; 512]) -> Option<Zeroizing<String>> {
    const MAX: usize = 256;
    let mut body = memo.as_slice();
    if body.first() == Some(&0xf6) {
        let length = usize::from(*body.get(1)?);
        if length <= 510 {
            body = body.get(2..2 + length)?;
        }
    }
    let end = body
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(0, |index| index + 1);
    let text = std::str::from_utf8(body.get(..end)?).ok()?;
    if text.is_empty() {
        return None;
    }
    let mut sanitized = Zeroizing::new(String::new());
    let mut characters = 0usize;
    for character in text.chars() {
        if characters >= MAX {
            break;
        }
        characters += 1;
        sanitized.push(if character.is_control() {
            ' '
        } else {
            character
        });
    }
    let trimmed = sanitized.trim();
    (!trimmed.is_empty()).then(|| Zeroizing::new(trimmed.to_owned()))
}
#[cfg(test)]
mod memo_tests {
    use super::memo_text;

    #[test]
    fn memos_are_bounded_printable_and_utf8_only() {
        let mut raw = [0; 512];
        raw[..5].copy_from_slice(b"hello");
        assert_eq!(memo_text(&raw).unwrap().as_str(), "hello");

        let mut zcash = [0; 512];
        zcash[0] = 0xf6;
        zcash[1] = 5;
        zcash[2..7].copy_from_slice(b"hello");
        assert_eq!(memo_text(&zcash).unwrap().as_str(), "hello");

        let mut escaped = [0; 512];
        escaped[..7].copy_from_slice(b"a\x1b[2Jb\x00");
        assert_eq!(memo_text(&escaped).unwrap().as_str(), "a [2Jb");

        let mut invalid = [0; 512];
        invalid[..2].copy_from_slice(&[0xff, 0xfe]);
        assert!(memo_text(&invalid).is_none());
        assert!(memo_text(&[0; 512]).is_none());
    }
}

pub(super) fn prepare(
    store: &WalletStore,
    account: u32,
    options: &Options,
    source: &DurableChain<V6Verifier>,
) -> Result<Scanner, Error> {
    if source.profile_id().map_err(|_| Error::Scan)? != options.profile {
        return Err(Error::Scan);
    }
    let checkpoint = store.checkpoint().map_err(storage)?;
    // Always include every issued transparent address, even when an older GUI
    // saved a smaller discovery window. Keep expansion within derivation bounds.
    let progress = store
        .account_progress()
        .map_err(storage)?
        .get(&account)
        .copied()
        .unwrap_or_default();
    let external = u32::try_from(progress.transparent_external)
        .ok()
        .filter(|count| *count <= 10_000)
        .ok_or(Error::Scan)?
        .max(options.external);
    let internal = u32::try_from(progress.transparent_internal)
        .ok()
        .filter(|count| *count <= 10_000)
        .ok_or(Error::Scan)?
        .max(options.internal);
    let watch = WatchAccount::from_seed(
        store.expose_seed().map_err(storage)?,
        checkpoint.network,
        account,
        external,
        internal,
    )
    .map_err(|_| Error::Scan)?;
    let mut scanner = Scanner::new(
        source,
        checkpoint.network,
        vec![watch],
        Limits {
            accounts: 1,
            transparent_addresses: 20_000,
            unspent_coins: 100_000,
            unspent_notes: 100_000,
        },
    )
    .map_err(|_| Error::Scan)?;
    let context = options.checkpoint.unwrap_or([0; 32]);
    // The authenticated scan cache is an optimization. On a failed validation,
    // rebuild from the validated root rather than blocking balance recovery.
    let restored = if options.rescan {
        false
    } else {
        scanner.restore_cache(store, source, context).unwrap_or(false)
    };
    let previous_tip = scanner.scanned_tip();
    let progress = scanner.sync(source, options.blocks).map_err(scan_error)?;
    if !progress.complete {
        return Err(Error::Scan);
    }
    if !restored || scanner.cache_was_migrated() || progress.tip != previous_tip {
        scanner
            .save_cache(store, source, context)
            .map_err(|_| Error::Scan)?;
    }
    Ok(scanner)
}

/// Bounded transparent gap-limit discovery over an already validated chain.
/// Observed indices are a lower bound: unused issued addresses leave no chain
/// trace. Nothing is issued, cached, signed, broadcast or exported.
pub(super) fn discover(
    store: &WalletStore,
    account: u32,
    options: &Options,
    discovery: &super::Discovery,
    source: &DurableChain<V6Verifier>,
) -> Result<serde_json::Value, Error> {
    if source.profile_id().map_err(|_| Error::Scan)? != options.profile {
        return Err(Error::Scan);
    }
    let checkpoint = store.checkpoint().map_err(storage)?;
    let issued = store
        .account_progress()
        .map_err(storage)?
        .get(&account)
        .copied()
        .unwrap_or_default();
    let issued_external = u32::try_from(issued.transparent_external).unwrap_or(u32::MAX);
    let issued_internal = u32::try_from(issued.transparent_internal).unwrap_or(u32::MAX);
    let mut window = discovery
        .start
        .max(issued_external.saturating_add(discovery.gap))
        .max(issued_internal.saturating_add(discovery.gap))
        .min(discovery.max);
    let mut saturated = false;
    let (scanner, observed) = loop {
        let watch = WatchAccount::from_seed(
            store.expose_seed().map_err(storage)?,
            checkpoint.network,
            account,
            window,
            window,
        )
        .map_err(|_| Error::Scan)?;
        let mut candidate = Scanner::new(
            source,
            checkpoint.network,
            vec![watch],
            Limits {
                accounts: 1,
                transparent_addresses: 20_000,
                unspent_coins: 100_000,
                unspent_notes: 100_000,
            },
        )
        .map_err(|_| Error::Scan)?;
        let mut batches = 0usize;
        loop {
            let progress = candidate
                .sync(source, discovery.blocks)
                .map_err(scan_error)?;
            if progress.complete {
                break;
            }
            batches = batches.saturating_add(1);
            if batches >= 10_000 {
                return Err(Error::Scan);
            }
        }
        let observed = candidate
            .observed_progress(source)
            .map_err(|_| Error::Scan)?
            .get(&account)
            .copied()
            .unwrap_or_default();
        let grow = observed
            .transparent_external
            .saturating_add(u64::from(discovery.gap))
            >= u64::from(window)
            || observed
                .transparent_internal
                .saturating_add(u64::from(discovery.gap))
                >= u64::from(window);
        if !grow {
            break (candidate, observed);
        }
        if window >= discovery.max {
            saturated = true;
            break (candidate, observed);
        }
        window = window.saturating_mul(2).min(discovery.max);
    };
    let balance = scanner.balance(source, account).map_err(|_| Error::Scan)?;
    let chain = source.chain().map_err(|_| Error::Scan)?;
    Ok(serde_json::json!({
        "checkpoint": receipt(store.checkpoint().map_err(storage)?, store.recovery_required().map_err(storage)?),
        "account": account,
        "gap": discovery.gap,
        "window": window,
        "saturated": saturated,
        "observation_is_lower_bound": true,
        "observed": {
            "transparent_external": observed.transparent_external.to_string(),
            "transparent_internal": observed.transparent_internal.to_string(),
            "private_external": observed.private_external.to_string(),
            "private_internal": observed.private_internal.to_string(),
        },
        "validated_tip": hex(&chain.tip()),
        "height": chain.height().to_string(),
        "validation_profile": hex(&options.profile),
        "confirmed_transparent_atoms": balance.transparent.atoms().to_string(),
        "immature_coinbase_atoms": balance.immature_coinbase.atoms().to_string(),
        "confirmed_private_atoms": balance.private.atoms().to_string(),
        "complete_to_local_tip": true,
    }))
}

#[cfg(test)]
#[path = "balance_tests.rs"]
mod tests;
