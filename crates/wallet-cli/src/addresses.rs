//! Persisted receive-address listing from the encrypted wallet counters.
//! Reserves nothing, scans no chain and never touches the password after unlock.
use super::*;

const LIMIT: u128 = 20;

#[derive(Serialize)]
pub(super) struct Entry {
    index: String,
    address_type: &'static str,
    address: String,
}

#[derive(Serialize)]
pub(super) struct Output {
    checkpoint: Receipt,
    account: u32,
    source: &'static str,
    address_limit: u128,
    addresses: Vec<Entry>,
}

/// Every index below the persisted counter was durably reserved before any
/// address was exposed. Listing the newest bounded slice reproduces the
/// previously issued receive addresses without guessing from chain activity.
pub(super) fn execute(store: &WalletStore, account: u32) -> Result<Output, Error> {
    let checkpoint = store.checkpoint().map_err(storage)?;
    let progress = store
        .account_progress()
        .map_err(storage)?
        .get(&account)
        .copied()
        .unwrap_or_default();
    // A recovery lock means the caller has not yet attested the counters from
    // trusted history. Do not present them as a complete issued-address list.
    let recovery_required = store.recovery_required().map_err(storage)?;
    if recovery_required {
        return Ok(Output {
            checkpoint: receipt(checkpoint, true),
            account,
            source: "issued",
            address_limit: LIMIT,
            addresses: Vec::new(),
        });
    }
    let seed = store.expose_seed().map_err(storage)?;
    let private = seed
        .private_account(checkpoint.network, account)
        .map_err(|_| Error::Storage)?;
    let mut addresses = Vec::new();

    let private_start = progress.private_external.saturating_sub(LIMIT);
    for index in (private_start..progress.private_external).rev() {
        let address = private
            .address(Scope::External, index)
            .map_err(|_| Error::Storage)?
            .encode();
        addresses.push(Entry {
            index: index.to_string(),
            address_type: "private",
            address,
        });
    }

    let transparent_end = u128::from(progress.transparent_external);
    let transparent_start = transparent_end.saturating_sub(LIMIT);
    for index in (transparent_start..transparent_end).rev() {
        let index = u32::try_from(index).map_err(|_| Error::Storage)?;
        let address = seed
            .transparent_key(checkpoint.network, account, Scope::External, index)
            .map_err(|_| Error::Storage)?
            .address()
            .encode();
        addresses.push(Entry {
            index: index.to_string(),
            address_type: "transparent",
            address,
        });
    }

    Ok(Output {
        checkpoint: receipt(checkpoint, recovery_required),
        account,
        source: "issued",
        address_limit: LIMIT,
        addresses,
    })
}
