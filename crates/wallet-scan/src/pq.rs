//! Transparent balance scanning for the experimental PQ testnet.
//! No mainnet or shielded-pool support is implied.
use super::{Error, Limits, require_retained};
use monario_address::pq::PqAddress;
use monario_chain::{
    Hash, LedgerView,
    header::merkle_root,
    ledger::{Coin, OutPoint, ShieldedTree},
    storage::DurableChain,
    transactions::{TransactionContext, TransactionVerifier},
};
use monario_monetary::Amount;
use monario_pq_consensus::transaction_auth::{
    Authorization, Output, SpendInput, SpendTransaction, TransactionEffects,
};
use monario_wallet::{
    Network, Scope, Seed,
    storage::{StorageError, WalletCheckpoint, WalletStore},
};
use sha2::{Digest, Sha256};
use std::io::{Cursor, Read};

fn read_bytes<const N: usize>(reader: &mut Cursor<&[u8]>) -> Result<[u8; N], Error> {
    let mut bytes = [0; N];
    reader
        .read_exact(&mut bytes)
        .map_err(|_| Error::InvalidBody)?;
    Ok(bytes)
}
use std::collections::{BTreeMap, BTreeSet};

/// One account's explicitly bounded set of already-issued PQ receive addresses.
pub struct WatchAccount {
    id: u32,
    network: Network,
    commitments: BTreeMap<[u8; 48], (Scope, u32)>,
}

impl WatchAccount {
    /// Derive a bounded testnet/regtest watch set; mainnet is always rejected.
    pub fn from_seed(
        seed: &Seed,
        network: Network,
        profile: Hash,
        id: u32,
        external: u32,
        internal: u32,
    ) -> Result<Self, Error> {
        if network == Network::Main
            || profile == [0; 32]
            || id >= 1 << 31
            || external > 10_000
            || internal > 10_000
            || external + internal == 0
        {
            return Err(Error::Configuration);
        }
        let mut commitments = BTreeMap::new();
        for (scope, count) in [(Scope::External, external), (Scope::Internal, internal)] {
            for index in 0..count {
                let key = seed
                    .pq_testnet_key(network, profile, id, scope, index)
                    .map_err(|_| Error::Configuration)?;
                if commitments
                    .insert(key.address().key_commitment(), (scope, index))
                    .is_some()
                {
                    return Err(Error::Configuration);
                }
            }
        }
        Ok(Self {
            id,
            network,
            commitments,
        })
    }
}

impl core::fmt::Debug for WatchAccount {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PqWatchAccount([REDACTED])")
    }
}

/// A current owned transparent output on the locally validated PQ testnet chain.
#[derive(Clone)]
pub struct OwnedCoin {
    /// Owning wallet account.
    pub account: u32,
    /// External or internal derivation branch.
    pub scope: Scope,
    /// Exact derived address index.
    pub index: u32,
    /// Validated chain outpoint.
    pub outpoint: OutPoint,
    /// Validated chain coin data.
    pub coin: Coin,
}

/// Result of one bounded scan batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    /// Last fully scanned chain tip.
    pub tip: Hash,
    /// Last fully scanned chain height.
    pub height: u64,
    /// Whether the scanner reached the validated local tip.
    pub complete: bool,
    /// A reorg required replay from the chain root.
    pub restarted: bool,
}

/// Confirmed balance for one account on the experimental transparent PQ profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Balance {
    /// Mature outputs spendable in the next block.
    pub spendable: Amount,
    /// Coinbase outputs that have not reached chain maturity.
    pub immature_coinbase: Amount,
}

#[derive(Clone)]
struct State {
    tip: Hash,
    height: u64,
    /// Full transparent UTXO view needed to independently recheck historical PQ spends.
    coins: BTreeMap<OutPoint, Coin>,
    owned: BTreeMap<OutPoint, OwnedCoin>,
    next_note: u32,
    // nullifier -> amount, creation height and transaction
    private: BTreeMap<Hash, (u64, u64, Hash)>,
    #[cfg(feature = "pq-shielded-testnet")]
    pool_history: monario_wallet::pq_shielded::PoolHistory,
}

impl State {
    fn empty(root: Hash) -> Self {
        Self {
            tip: root,
            height: 0,
            coins: BTreeMap::new(),
            owned: BTreeMap::new(),
            next_note: 0,
            private: BTreeMap::new(),
            #[cfg(feature = "pq-shielded-testnet")]
            pool_history: monario_wallet::pq_shielded::PoolHistory::default(),
        }
    }
}

/// Incremental scanner for an explicitly selected PQ testnet chain.
/// Its encrypted wallet cache contains only authenticated derived state.
pub struct Scanner {
    profile: Hash,
    root: Hash,
    network: Network,
    watched: BTreeMap<[u8; 48], (u32, Scope, u32)>,
    limits: Limits,
    state: State,
    #[cfg(feature = "pq-shielded-testnet")]
    receivers: Vec<monario_wallet::pq_shielded::PqShieldedTestnetKey>,
}

impl Scanner {
    /// Bind the scanner to one validated chain profile and bounded watch set.
    pub fn new(
        source: &DurableChain<impl TransactionVerifier>,
        network: Network,
        accounts: Vec<WatchAccount>,
        limits: Limits,
    ) -> Result<Self, Error> {
        if network == Network::Main
            || limits.accounts == 0
            || limits.accounts > 128
            || limits.transparent_addresses == 0
            || limits.unspent_coins == 0
            || accounts.is_empty()
            || accounts.len() > limits.accounts
        {
            return Err(Error::Configuration);
        }
        let profile = source.profile_id()?;
        let mut ids = BTreeSet::new();
        let mut watched = BTreeMap::new();
        for account in accounts {
            if account.network != network || !ids.insert(account.id) {
                return Err(Error::Configuration);
            }
            for (commitment, (scope, index)) in account.commitments {
                if watched.len() >= limits.transparent_addresses
                    || watched
                        .insert(commitment, (account.id, scope, index))
                        .is_some()
                {
                    return Err(Error::Capacity);
                }
            }
        }
        let root = source.chain()?.root_id();
        Ok(Self {
            profile,
            root,
            network,
            watched,
            limits,
            state: State::empty(root),
            #[cfg(feature = "pq-shielded-testnet")]
            receivers: Vec::new(),
        })
    }

    /// Bind one account's private receiver range before restoring its snapshot.
    #[cfg(feature = "pq-shielded-testnet")]
    pub fn watch_private(
        &mut self,
        seed: &Seed,
        account: u32,
        external: u32,
        internal: u32,
    ) -> Result<(), Error> {
        if self.state.height != 0
            || !self.receivers.is_empty()
            || external == 0
            || external > 10000
            || internal > 10000
            || self.watched.values().any(|(owner, _, _)| *owner != account)
        {
            return Err(Error::Configuration);
        }
        let mut keys = Vec::new();
        for (scope, count) in [(Scope::External, external), (Scope::Internal, internal)] {
            for index in 0..count {
                keys.push(
                    seed.pq_shielded_testnet_key(self.network, self.profile, account, scope, index)
                        .map_err(|_| Error::Configuration)?,
                );
            }
        }
        self.receivers = keys;
        Ok(())
    }

    /// Unspent private amounts with authenticated creation height and transaction.
    pub fn private_receipts(
        &self,
        source: &DurableChain<impl TransactionVerifier>,
    ) -> Result<impl Iterator<Item = &(u64, u64, Hash)>, Error> {
        self.current(source)?;
        Ok(self.state.private.values())
    }

    /// Current authenticated shared-pool history for this shielded scan.
    #[cfg(feature = "pq-shielded-testnet")]
    pub fn pool_history(
        &self,
        source: &DurableChain<impl TransactionVerifier>,
    ) -> Result<&monario_wallet::pq_shielded::PoolHistory, Error> {
        self.current(source)?;
        if self.receivers.is_empty() {
            return Err(Error::Configuration);
        }
        if self.state.pool_history.output_count() != self.state.next_note as usize {
            return Err(Error::InvalidBody);
        }
        Ok(&self.state.pool_history)
    }

    fn cache_context(&self) -> Hash {
        let mut bytes = b"Monario/pq-wallet-scan/v3\0".to_vec();
        bytes.extend(self.profile);
        bytes.extend(self.root);
        bytes.push(match self.network {
            Network::Test => 1,
            Network::Regtest => 2,
            Network::Main => 3,
        });
        bytes.extend((self.limits.accounts as u64).to_le_bytes());
        bytes.extend((self.limits.transparent_addresses as u64).to_le_bytes());
        bytes.extend((self.limits.unspent_coins as u64).to_le_bytes());
        for (commitment, (account, scope, index)) in &self.watched {
            bytes.extend(commitment);
            bytes.extend(account.to_le_bytes());
            bytes.push(match scope {
                Scope::External => 0,
                Scope::Internal => 1,
            });
            bytes.extend(index.to_le_bytes());
        }
        #[cfg(feature = "pq-shielded-testnet")]
        for key in &self.receivers {
            bytes.extend(key.spend_key_commitment());
        }
        Sha256::digest(bytes).into()
    }

    /// Last processed block. Only a completed sync makes balances current.
    pub fn scanned_tip(&self) -> Hash {
        self.state.tip
    }

    /// Restore the encrypted scan projection if its chain tip remains on this chain.
    /// The wallet authenticates the cache; a disconnected tip is treated as a reorg
    /// and causes a full rescan from the root.
    pub fn restore_cache(
        &mut self,
        wallet: &WalletStore,
        source: &DurableChain<impl TransactionVerifier>,
    ) -> Result<bool, Error> {
        if source.profile_id()? != self.profile || source.chain()?.root_id() != self.root {
            return Err(Error::WrongChain);
        }
        let Some(encoded) = wallet
            .load_scan_cache(self.cache_context())
            .map_err(|_| Error::InvalidBody)?
        else {
            return Ok(false);
        };
        let mut reader = Cursor::new(encoded.as_slice());
        let mut magic = [0; 8];
        reader
            .read_exact(&mut magic)
            .map_err(|_| Error::InvalidBody)?;
        #[cfg(feature = "pq-shielded-testnet")]
        if &magic != b"MONPQSC2" {
            return Ok(false);
        }
        #[cfg(not(feature = "pq-shielded-testnet"))]
        if &magic != b"MONPQSC1" {
            return Err(Error::InvalidBody);
        }
        let tip = read_bytes::<32>(&mut reader)?;
        let height = u64::from_le_bytes(read_bytes::<8>(&mut reader)?);
        let Some(info) = source.block_info(&tip)? else {
            return Ok(false);
        };
        if info.height != height || (height == 0 && tip != self.root) {
            return Ok(false);
        }
        let count = u32::from_le_bytes(read_bytes::<4>(&mut reader)?) as usize;
        if count > self.limits.unspent_coins {
            return Err(Error::Capacity);
        }
        let mut state = State {
            tip,
            height,
            coins: BTreeMap::new(),
            owned: BTreeMap::new(),
            next_note: 0,
            private: BTreeMap::new(),
            #[cfg(feature = "pq-shielded-testnet")]
            pool_history: monario_wallet::pq_shielded::PoolHistory::default(),
        };
        for _ in 0..count {
            let outpoint = OutPoint {
                transaction: read_bytes::<32>(&mut reader)?,
                index: u32::from_le_bytes(read_bytes::<4>(&mut reader)?),
            };
            let value = Amount::from_atoms(u64::from_le_bytes(read_bytes::<8>(&mut reader)?))
                .map_err(|_| Error::InvalidBody)?;
            let created_height = u64::from_le_bytes(read_bytes::<8>(&mut reader)?);
            let coinbase = match read_bytes::<1>(&mut reader)?[0] {
                0 => false,
                1 => true,
                _ => return Err(Error::InvalidBody),
            };
            let script_len = u16::from_le_bytes(read_bytes::<2>(&mut reader)?) as usize;
            if !matches!(script_len, 52 | 1064) || created_height > height {
                return Err(Error::InvalidBody);
            }
            let mut script = vec![0; script_len];
            reader
                .read_exact(&mut script)
                .map_err(|_| Error::InvalidBody)?;
            let pool = script_len == 1064 && script.starts_with(b"MPF4") && outpoint.index == 0;
            if !pool && (script_len != 52 || &script[..4] != b"MPQO") {
                return Err(Error::InvalidBody);
            }
            let coin = Coin {
                value,
                script,
                created_height,
                coinbase,
            };
            if state.coins.insert(outpoint, coin.clone()).is_some() {
                return Err(Error::InvalidBody);
            }
            if pool {
                continue;
            }
            let commitment: [u8; 48] = coin.script[4..]
                .try_into()
                .map_err(|_| Error::InvalidBody)?;
            if let Some((account, scope, index)) = self.watched.get(&commitment) {
                state.owned.insert(
                    outpoint,
                    OwnedCoin {
                        account: *account,
                        scope: *scope,
                        index: *index,
                        outpoint,
                        coin,
                    },
                );
            }
        }
        state.next_note = u32::from_le_bytes(read_bytes(&mut reader)?);
        let count = u32::from_le_bytes(read_bytes(&mut reader)?);
        if count > state.next_note || count as usize > self.limits.unspent_notes {
            return Err(Error::Capacity);
        }
        for _ in 0..count {
            let nf = read_bytes(&mut reader)?;
            let amount = u64::from_le_bytes(read_bytes(&mut reader)?);
            let created = u64::from_le_bytes(read_bytes(&mut reader)?);
            let tx = read_bytes(&mut reader)?;
            if created == 0
                || created > height
                || amount == 0
                || state.private.insert(nf, (amount, created, tx)).is_some()
            {
                return Err(Error::InvalidBody);
            }
        }
        #[cfg(feature = "pq-shielded-testnet")]
        {
            let history_len = u32::from_le_bytes(read_bytes(&mut reader)?) as usize;
            if history_len > monario_wallet::storage::SCAN_CACHE_MAX_BYTES {
                return Err(Error::Capacity);
            }
            let mut history = vec![0; history_len];
            reader
                .read_exact(&mut history)
                .map_err(|_| Error::InvalidBody)?;
            state.pool_history = monario_wallet::pq_shielded::PoolHistory::decode_cache(&history)
                .map_err(|_| Error::InvalidBody)?;
            if state.pool_history.output_count() != state.next_note as usize {
                return Err(Error::InvalidBody);
            }
        }
        if reader.position() as usize != encoded.len() {
            return Err(Error::InvalidBody);
        }
        self.state = state;
        Ok(true)
    }

    /// Persist a complete scan projection in the wallet's encrypted cache.
    pub fn save_cache(
        &self,
        wallet: &WalletStore,
        source: &DurableChain<impl TransactionVerifier>,
    ) -> Result<(), Error> {
        self.current(source)?;
        let mut encoded = zeroize::Zeroizing::new(Vec::new());
        #[cfg(feature = "pq-shielded-testnet")]
        encoded.extend(b"MONPQSC2");
        #[cfg(not(feature = "pq-shielded-testnet"))]
        encoded.extend(b"MONPQSC1");
        encoded.extend(self.state.tip);
        encoded.extend(self.state.height.to_le_bytes());
        let count = u32::try_from(self.state.coins.len()).map_err(|_| Error::Capacity)?;
        encoded.extend(count.to_le_bytes());
        for (outpoint, coin) in &self.state.coins {
            if !matches!(coin.script.len(), 52 | 1064) {
                return Err(Error::InvalidBody);
            }
            encoded.extend(outpoint.transaction);
            encoded.extend(outpoint.index.to_le_bytes());
            encoded.extend(coin.value.atoms().to_le_bytes());
            encoded.extend(coin.created_height.to_le_bytes());
            encoded.push(u8::from(coin.coinbase));
            encoded.extend(
                u16::try_from(coin.script.len())
                    .map_err(|_| Error::Capacity)?
                    .to_le_bytes(),
            );
            encoded.extend(&coin.script);
            if encoded.len() > monario_wallet::storage::SCAN_CACHE_MAX_BYTES {
                // Caching is an optimization; a large UTXO set must not block a
                // validated balance from being returned.
                return Ok(());
            }
        }
        encoded.extend(self.state.next_note.to_le_bytes());
        let private_count = u32::try_from(self.state.private.len()).map_err(|_| Error::Capacity)?;
        encoded.extend(private_count.to_le_bytes());
        for (nf, (value, height, tx)) in &self.state.private {
            encoded.extend(nf);
            encoded.extend(value.to_le_bytes());
            encoded.extend(height.to_le_bytes());
            encoded.extend(tx);
            if encoded.len() > monario_wallet::storage::SCAN_CACHE_MAX_BYTES {
                return Ok(());
            }
        }
        #[cfg(feature = "pq-shielded-testnet")]
        {
            let history = match self.state.pool_history.encode_cache() {
                Ok(history) => history,
                Err(_) => return Ok(()),
            };
            encoded.extend(
                u32::try_from(history.len())
                    .map_err(|_| Error::Capacity)?
                    .to_le_bytes(),
            );
            if encoded.len().saturating_add(history.len())
                > monario_wallet::storage::SCAN_CACHE_MAX_BYTES
            {
                return Ok(());
            }
            encoded.extend(history);
        }
        if encoded.len() > monario_wallet::storage::SCAN_CACHE_MAX_BYTES {
            return Ok(());
        }
        wallet
            .save_scan_cache(self.cache_context(), &encoded)
            .map_err(|_| Error::InvalidBody)
    }

    /// Scan at most `blocks` validated bodies. On an error, cached in-memory state
    /// is discarded so no partial or stale balance can be mistaken for current.
    pub fn sync(
        &mut self,
        source: &DurableChain<impl TransactionVerifier>,
        blocks: usize,
    ) -> Result<Progress, Error> {
        if blocks == 0 || source.profile_id()? != self.profile {
            return Err(if blocks == 0 {
                Error::Configuration
            } else {
                Error::WrongChain
            });
        }
        let chain = source.chain()?;
        if self.state.tip == chain.tip() {
            return Ok(Progress {
                tip: self.state.tip,
                height: self.state.height,
                complete: true,
                restarted: false,
            });
        }
        if self.state.height == 0 {
            require_retained(0, source.history_floor()?)?;
        }
        let mut restarted = false;
        let mut route = chain
            .route_to_tip(self.state.tip)
            .map_err(|error| match error {
                monario_chain::Error::HistoryUnavailable => Error::SourceHistory,
                _ => Error::WrongChain,
            })?;
        if !route.disconnected.is_empty() {
            self.state = State::empty(self.root);
            require_retained(0, source.history_floor()?)?;
            restarted = true;
            route = chain.route_to_tip(self.root).map_err(|error| match error {
                monario_chain::Error::HistoryUnavailable => Error::SourceHistory,
                _ => Error::WrongChain,
            })?;
        }
        for id in route.connected.into_iter().take(blocks) {
            if let Err(error) = self.scan_block(source, id) {
                self.state = State::empty(self.root);
                return Err(error);
            }
        }
        let tip = chain.tip();
        Ok(Progress {
            tip: self.state.tip,
            height: self.state.height,
            complete: self.state.tip == tip,
            restarted,
        })
    }

    /// Return confirmed mature and immature funds only when fully caught up.
    pub fn balance(
        &self,
        source: &DurableChain<impl TransactionVerifier>,
        account: u32,
    ) -> Result<Balance, Error> {
        self.current(source)?;
        let next_height = self.state.height.checked_add(1).ok_or(Error::Amount)?;
        let maturity = source.coinbase_maturity()?;
        let mut balance = Balance {
            spendable: Amount::ZERO,
            immature_coinbase: Amount::ZERO,
        };
        for owned in self
            .state
            .owned
            .values()
            .filter(|coin| coin.account == account)
        {
            let target = if owned.coin.coinbase
                && next_height
                    .checked_sub(owned.coin.created_height)
                    .ok_or(Error::Amount)?
                    < maturity
            {
                &mut balance.immature_coinbase
            } else {
                &mut balance.spendable
            };
            *target = target
                .checked_add(owned.coin.value)
                .map_err(|_| Error::Amount)?;
        }
        Ok(balance)
    }

    /// Current owned outputs for explicit spending selection.
    pub fn unspent_coins(
        &self,
        source: &DurableChain<impl TransactionVerifier>,
    ) -> Result<&BTreeMap<OutPoint, OwnedCoin>, Error> {
        self.current(source)?;
        Ok(&self.state.owned)
    }

    /// Build, durably reserve, sign, verify and bind a transparent PQ testnet
    /// payment using only this account's mature, unreserved outputs.
    pub fn construct_payment(
        &mut self,
        source: &DurableChain<impl TransactionVerifier>,
        wallet: &mut WalletStore,
        account: u32,
        recipient: &str,
        amount_atoms: u64,
        fee_atoms: u64,
        expiry_height: u64,
    ) -> Result<ConstructedPayment, BuildError> {
        self.current(source).map_err(BuildError::Scan)?;
        if wallet.checkpoint().map_err(BuildError::Wallet)?.network != self.network {
            return Err(BuildError::Key);
        }
        if amount_atoms == 0 {
            return Err(BuildError::Amount);
        }
        let recipient = PqAddress::decode(recipient, self.network, self.profile)
            .map_err(|_| BuildError::Recipient)?;
        let chain = source
            .chain()
            .map_err(|error| BuildError::Scan(Error::from(error)))?;
        let next_height = chain.height().checked_add(1).ok_or(BuildError::Amount)?;
        if expiry_height <= next_height
            || expiry_height > next_height.checked_add(100).ok_or(BuildError::Expiry)?
        {
            return Err(BuildError::Expiry);
        }
        let required = amount_atoms
            .checked_add(fee_atoms)
            .ok_or(BuildError::Amount)?;
        let maturity = source
            .coinbase_maturity()
            .map_err(|error| BuildError::Scan(Error::from(error)))?;
        let reservations = wallet.reservations().map_err(BuildError::Wallet)?;
        let reserved: BTreeSet<_> = reservations
            .values()
            .flat_map(|reservation| reservation.inputs.iter())
            .filter_map(|input| match input {
                monario_wallet::storage::pending::Input::Transparent { transaction, index } => {
                    Some(OutPoint {
                        transaction: *transaction,
                        index: *index,
                    })
                }
                monario_wallet::storage::pending::Input::Private { .. } => None,
            })
            .collect();
        let seed = wallet.expose_seed().map_err(BuildError::Wallet)?;
        let mut candidates = Vec::new();
        for owned in self
            .state
            .owned
            .values()
            .filter(|coin| coin.account == account)
        {
            if reserved.contains(&owned.outpoint) {
                continue;
            }
            if owned.coin.coinbase
                && next_height
                    .checked_sub(owned.coin.created_height)
                    .ok_or(BuildError::Amount)?
                    < maturity
            {
                continue;
            }
            let key = seed
                .pq_testnet_key(
                    self.network,
                    self.profile,
                    account,
                    owned.scope,
                    owned.index,
                )
                .map_err(|_| BuildError::Key)?;
            if key.address().key_commitment() != owned.coin.script[4..] {
                return Err(BuildError::Key);
            }
            candidates.push((owned, key));
        }
        candidates.sort_by(|left, right| {
            left.0
                .coin
                .value
                .atoms()
                .cmp(&right.0.coin.value.atoms())
                .then_with(|| left.0.outpoint.cmp(&right.0.outpoint))
        });
        let mut selected = Vec::new();
        if let Some(index) = candidates
            .iter()
            .position(|(coin, _)| coin.coin.value.atoms() >= required)
        {
            selected.push(candidates.remove(index));
        } else {
            candidates.sort_by(|left, right| {
                right
                    .0
                    .coin
                    .value
                    .atoms()
                    .cmp(&left.0.coin.value.atoms())
                    .then_with(|| left.0.outpoint.cmp(&right.0.outpoint))
            });
            let mut total = 0_u64;
            for candidate in candidates {
                total = total
                    .checked_add(candidate.0.coin.value.atoms())
                    .ok_or(BuildError::Amount)?;
                selected.push(candidate);
                if total >= required {
                    break;
                }
                if selected.len() == SpendTransaction::MAX_INPUTS {
                    return Err(BuildError::TooManyInputs);
                }
            }
        }
        let total = selected.iter().try_fold(0_u64, |sum, (coin, _)| {
            sum.checked_add(coin.coin.value.atoms())
                .ok_or(BuildError::Amount)
        })?;
        if total < required {
            return Err(BuildError::InsufficientFunds);
        }
        if selected.len() > SpendTransaction::MAX_INPUTS {
            return Err(BuildError::TooManyInputs);
        }
        let change = total - required;
        let change_address = if change > 0 {
            let change_index = wallet
                .account_progress()
                .map_err(BuildError::Wallet)?
                .get(&account)
                .map_or(0, |progress| progress.pq_internal);
            let change_index = u32::try_from(change_index).map_err(|_| BuildError::Key)?;
            let change_key = seed
                .pq_testnet_key(
                    self.network,
                    self.profile,
                    account,
                    Scope::Internal,
                    change_index,
                )
                .map_err(|_| BuildError::Key)?;
            let commitment = change_key.address().key_commitment();
            if self.watched.get(&commitment) != Some(&(account, Scope::Internal, change_index)) {
                return Err(BuildError::ChangeNotWatched);
            }
            let issued = wallet
                .next_pq_address(account, Scope::Internal, self.profile)
                .map_err(BuildError::Wallet)?;
            if issued.index != change_index || issued.address.key_commitment() != commitment {
                return Err(BuildError::Key);
            }
            Some((commitment, issued.checkpoint))
        } else {
            None
        };
        let reservation = wallet
            .reserve_inputs(
                self.profile,
                self.state.tip,
                expiry_height,
                selected
                    .iter()
                    .map(
                        |(owned, _)| monario_wallet::storage::pending::Input::Transparent {
                            transaction: owned.outpoint.transaction,
                            index: owned.outpoint.index,
                        },
                    )
                    .collect(),
            )
            .map_err(BuildError::Wallet)?;
        let mut outputs = vec![Output {
            key_commitment: recipient.key_commitment(),
            value_atoms: amount_atoms,
        }];
        if let Some((change_commitment, _)) = change_address {
            outputs.push(Output {
                key_commitment: change_commitment,
                value_atoms: change,
            });
        }
        let effects = TransactionEffects::new(outputs, fee_atoms, expiry_height)
            .map_err(|_| BuildError::Amount)?;
        let mut inputs = Vec::with_capacity(selected.len());
        for (coin, key) in selected {
            let authorization = Authorization::sign(
                key.signing_key(),
                self.profile,
                coin.outpoint.transaction,
                coin.outpoint.index,
                &effects,
            )
            .map_err(|_| BuildError::Signing)?;
            inputs.push(SpendInput {
                previous_transaction: coin.outpoint.transaction,
                previous_index: coin.outpoint.index,
                authorization,
            });
        }
        let transaction =
            SpendTransaction::new(inputs, effects).map_err(|_| BuildError::Encoding)?;
        let bytes = transaction.encode().map_err(|_| BuildError::Encoding)?;
        let id = transaction.id().map_err(|_| BuildError::Encoding)?;
        chain
            .verifier()
            .verify(
                &bytes,
                TransactionContext {
                    height: next_height,
                    median_time_past: chain.median_time_past(),
                    state: chain.ledger(),
                },
            )
            .map_err(|_| BuildError::Verification)?;
        let checkpoint = wallet
            .bind_reservation(reservation, id, &bytes)
            .map_err(BuildError::Wallet)?;
        Ok(ConstructedPayment {
            bytes,
            id,
            fee_atoms,
            change_atoms: change,
            reservation,
            checkpoint,
        })
    }

    fn current(&self, source: &DurableChain<impl TransactionVerifier>) -> Result<(), Error> {
        if source.profile_id()? != self.profile || source.chain()?.root_id() != self.root {
            return Err(Error::WrongChain);
        }
        if self.state.tip != source.chain()?.tip() {
            return Err(Error::NotSynced);
        }
        Ok(())
    }

    fn scan_block(
        &mut self,
        source: &DurableChain<impl TransactionVerifier>,
        id: Hash,
    ) -> Result<(), Error> {
        let chain = source.chain()?;
        let info = source.block_info(&id)?.ok_or(Error::InvalidBody)?;
        let parent_id = info.parent.ok_or(Error::InvalidBody)?;
        let parent = source.block_info(&parent_id)?.ok_or(Error::InvalidBody)?;
        let block = source.stored_block(id)?;
        if info.parent != Some(self.state.tip)
            || info.height != self.state.height.checked_add(1).ok_or(Error::InvalidBody)?
            || block.header.parent != self.state.tip
            || block.header.commitment != info.commitment
        {
            return Err(Error::InvalidBody);
        }
        let verifier = chain.verifier();
        let base = chain.ledger();
        let mut ids = Vec::with_capacity(block.transactions.len());
        for raw in &block.transactions {
            let view = ScanLedger {
                base,
                coins: &self.state.coins,
            };
            let verified = verifier
                .verify(
                    raw,
                    TransactionContext {
                        height: info.height,
                        median_time_past: chain.median_time_past(),
                        state: &view,
                    },
                )
                .map_err(|_| Error::InvalidBody)?;
            if verified.has_shielded_bundle || verified.ironwood.is_some() {
                return Err(Error::InvalidBody);
            }
            #[cfg(feature = "pq-shielded-testnet")]
            if !self.receivers.is_empty() {
                let (spent, records) = self
                    .state
                    .pool_history
                    .apply_verified_delta(raw)
                    .map_err(|_| Error::InvalidBody)?;
                for nf in spent {
                    self.state.private.remove(&nf);
                }
                for (index, record) in records {
                    let pos = self.state.next_note;
                    self.state.next_note = pos.checked_add(1).ok_or(Error::Capacity)?;
                    let (enc, ct) = record.recipient_ciphertext();
                    for key in &self.receivers {
                        if let Ok(note) = key.open_note(index, &record.commitment(), enc, ct) {
                            let nf = key.nullifier(&note, pos).map_err(|_| Error::InvalidBody)?;
                            if self.state.private.len() >= self.limits.unspent_notes
                                || self
                                    .state
                                    .private
                                    .insert(nf, (note.amount(), info.height, verified.id))
                                    .is_some()
                            {
                                return Err(Error::Capacity);
                            }
                            break;
                        }
                    }
                }
            }
            ids.push((verified.id, verified.authorization_digest));
            for input in &verified.inputs {
                self.state.coins.remove(input).ok_or(Error::InvalidBody)?;
                self.state.owned.remove(input);
            }
            for (index, output) in verified.outputs.into_iter().enumerate() {
                if self.state.coins.len() >= self.limits.unspent_coins {
                    return Err(Error::Capacity);
                }
                let pool =
                    output.script.len() == 1064 && output.script.starts_with(b"MPF4") && index == 0;
                if !pool && (output.script.len() != 52 || &output.script[..4] != b"MPQO") {
                    return Err(Error::InvalidBody);
                }
                let outpoint = OutPoint {
                    transaction: verified.id,
                    index: u32::try_from(index).map_err(|_| Error::InvalidBody)?,
                };
                let coin = Coin {
                    value: output.value,
                    script: output.script,
                    created_height: info.height,
                    coinbase: verified.coinbase_height.is_some(),
                };
                if self.state.coins.insert(outpoint, coin.clone()).is_some() {
                    return Err(Error::InvalidBody);
                }
                if pool {
                    continue;
                }
                let commitment: [u8; 48] = coin.script[4..]
                    .try_into()
                    .map_err(|_| Error::InvalidBody)?;
                if let Some((account, scope, address_index)) = self.watched.get(&commitment) {
                    if self.state.owned.len() >= self.limits.unspent_coins {
                        return Err(Error::Capacity);
                    }
                    self.state.owned.insert(
                        outpoint,
                        OwnedCoin {
                            account: *account,
                            scope: *scope,
                            index: *address_index,
                            outpoint,
                            coin,
                        },
                    );
                }
            }
        }
        let commitment = verifier
            .block_commitment_with_state(parent.commitment, info.height, &ids, info.shielded_root)
            .map_err(|_| Error::InvalidBody)?;
        let txids: Vec<_> = ids.iter().map(|(txid, _)| *txid).collect();
        if commitment != info.commitment
            || merkle_root(&txids).map_err(|_| Error::InvalidBody)? != block.header.merkle_root
        {
            return Err(Error::InvalidBody);
        }
        self.state.tip = id;
        self.state.height = info.height;
        Ok(())
    }
}

/// Canonically signed payment ready for submission to a compatible PQ testnet node.
pub struct ConstructedPayment {
    bytes: Vec<u8>,
    /// Identifier of the exact signed transaction bytes.
    pub id: Hash,
    /// Exact fee in base units.
    pub fee_atoms: u64,
    /// Change sent to the caller-provided internal key commitment.
    pub change_atoms: u64,
    /// Durable encrypted-wallet claim retained across restarts and reorgs.
    pub reservation: [u8; 16],
    /// Fresh rollback receipt after binding the signed transaction.
    pub checkpoint: WalletCheckpoint,
}

impl ConstructedPayment {
    /// Expose signed bytes for an explicit submission step.
    pub fn expose_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl core::fmt::Debug for ConstructedPayment {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ConstructedPqPayment([REDACTED])")
    }
}

/// Failures constructing an experimental PQ testnet payment.
#[derive(Debug)]
pub enum BuildError {
    Scan(Error),
    Wallet(StorageError),
    Amount,
    Recipient,
    Key,
    ChangeNotWatched,
    Expiry,
    InsufficientFunds,
    TooManyInputs,
    Signing,
    Encoding,
    Verification,
}

impl From<StorageError> for BuildError {
    fn from(error: StorageError) -> Self {
        Self::Wallet(error)
    }
}

struct ScanLedger<'a> {
    base: &'a dyn LedgerView,
    coins: &'a BTreeMap<OutPoint, Coin>,
}

impl LedgerView for ScanLedger<'_> {
    fn service_entry(&self, id: &Hash) -> Option<&monario_chain::service::Entry> {
        self.base.service_entry(id)
    }
    fn service_collateral(&self, point: &OutPoint) -> Option<Hash> {
        self.base.service_collateral(point)
    }
    fn service_operator(&self, key: &[u8; 33]) -> Option<Hash> {
        self.base.service_operator(key)
    }
    fn service_count(&self) -> usize {
        self.base.service_count()
    }
    fn service_due(&self, height: u64) -> Vec<Hash> {
        self.base.service_due(height)
    }
    fn service_slots(&self) -> Vec<u32> {
        self.base.service_slots()
    }
    fn shielded(&self) -> &ShieldedTree {
        self.base.shielded()
    }
    fn has_nullifier(&self, nullifier: &Hash) -> bool {
        self.base.has_nullifier(nullifier)
    }
    fn has_anchor(&self, anchor: &Hash) -> bool {
        self.base.has_anchor(anchor)
    }
    fn coin(&self, outpoint: &OutPoint) -> Option<&Coin> {
        self.coins.get(outpoint)
    }
    fn contains_transaction(&self, id: &Hash) -> bool {
        self.base.contains_transaction(id)
    }
    fn supply(&self) -> monario_monetary::Supply {
        self.base.supply()
    }
}
