//! Session-local balance scanning for the experimental transparent PQ testnet.
//! No mainnet, shielded-pool or wallet-storage cache support is implied.
use super::{Error, Limits, require_retained};
use monario_chain::{
    Hash, LedgerView,
    header::merkle_root,
    ledger::{Coin, OutPoint, ShieldedTree},
    storage::DurableChain,
    transactions::{TransactionContext, TransactionVerifier},
};
use monario_monetary::Amount;
use monario_pq_consensus::transaction_auth::TestnetVerifier;
use monario_wallet::{Network, Scope, Seed};
use std::collections::{BTreeMap, BTreeSet};

/// One account's explicitly bounded set of already-issued PQ receive addresses.
pub struct WatchAccount {
    id: u32,
    network: Network,
    commitments: BTreeMap<Hash, (Scope, u32)>,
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
                    .pq_testnet_key(network, profile, id, index)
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
}

impl State {
    fn empty(root: Hash) -> Self {
        Self {
            tip: root,
            height: 0,
            coins: BTreeMap::new(),
            owned: BTreeMap::new(),
        }
    }
}

/// Incremental in-memory scanner for an explicitly selected PQ testnet chain.
/// Reorgs replay from the root; callers must not use this as a persistent wallet cache.
pub struct Scanner {
    profile: Hash,
    root: Hash,
    watched: BTreeMap<Hash, (u32, Scope, u32)>,
    limits: Limits,
    state: State,
}

impl Scanner {
    /// Bind the scanner to one validated chain profile and bounded watch set.
    pub fn new(
        source: &DurableChain<TestnetVerifier>,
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
            watched,
            limits,
            state: State::empty(root),
        })
    }

    /// Scan at most `blocks` validated bodies. On an error, cached in-memory state
    /// is discarded so no partial or stale balance can be mistaken for current.
    pub fn sync(
        &mut self,
        source: &DurableChain<TestnetVerifier>,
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
        require_retained(0, source.history_floor()?)?;
        let mut restarted = false;
        let mut route = chain
            .route_to_tip(self.state.tip)
            .map_err(|error| match error {
                monario_chain::Error::HistoryUnavailable => Error::SourceHistory,
                _ => Error::WrongChain,
            })?;
        if !route.disconnected.is_empty() {
            self.state = State::empty(self.root);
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
        source: &DurableChain<TestnetVerifier>,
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
        source: &DurableChain<TestnetVerifier>,
    ) -> Result<&BTreeMap<OutPoint, OwnedCoin>, Error> {
        self.current(source)?;
        Ok(&self.state.owned)
    }

    fn current(&self, source: &DurableChain<TestnetVerifier>) -> Result<(), Error> {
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
        source: &DurableChain<TestnetVerifier>,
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
            ids.push((verified.id, verified.authorization_digest));
            for input in &verified.inputs {
                self.state.coins.remove(input).ok_or(Error::InvalidBody)?;
                self.state.owned.remove(input);
            }
            for (index, output) in verified.outputs.into_iter().enumerate() {
                if self.state.coins.len() >= self.limits.unspent_coins {
                    return Err(Error::Capacity);
                }
                if output.script.len() != 36 || &output.script[..4] != b"MPQO" {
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
                let commitment: Hash = coin.script[4..]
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
