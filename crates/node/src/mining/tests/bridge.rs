pub(super) use crate::pq_pool::Verifier;
use crate::pq_pool::*;
use monario_chain::{
    LedgerView,
    ledger::OutPoint,
    transactions::{TransactionContext, TransactionError as Error, TransactionVerifier},
};
use monario_pq_consensus::transaction_auth::TestnetVerifier;
use sha2::{Digest, Sha256};
type Store = monario_chain::storage::DurableChain<Verifier>;

fn exclusion(spent: &[Hash], mut key: Hash) -> Vec<u8> {
    use std::collections::BTreeMap;
    let mut nodes: BTreeMap<_, _> = spent.iter().map(|nf| (*nf, id(nf))).collect();
    let mut empty = [0; 32];
    let mut path = Vec::with_capacity(PATH);
    for level in 0..256 {
        let sibling = |mut k: Hash| {
            k[level / 8] ^= 1 << (level % 8);
            k
        };
        path.extend(nodes.get(&sibling(key)).unwrap_or(&empty));
        let parent = |mut k: Hash| {
            k[level / 8] &= !(1 << (level % 8));
            k
        };
        let get = |k| nodes.get(&k).copied().unwrap_or(empty);
        nodes = nodes
            .keys()
            .map(|k| {
                let p = parent(*k);
                (p, pair(b"MNS4", get(p), get(sibling(p))))
            })
            .collect();
        key = parent(key);
        empty = pair(b"MNS4", empty, empty);
    }
    path
}

fn root(leaves: Vec<Hash>) -> Hash {
    membership(leaves, 0).0
}

fn membership(mut leaves: Vec<Hash>, mut position: usize) -> (Hash, Vec<u8>) {
    let mut path = Vec::new();
    let mut empty = [0; 32];
    let pair = |a: Hash, b: Hash| -> Hash {
        Sha256::new()
            .chain_update(b"MNT1")
            .chain_update(a)
            .chain_update(b)
            .finalize()
            .into()
    };
    for _ in 0..32 {
        path.extend(leaves.get(position ^ 1).unwrap_or(&empty));
        position >>= 1;
        leaves = leaves
            .chunks(2)
            .map(|c| pair(c[0], c.get(1).copied().unwrap_or(empty)))
            .collect();
        empty = pair(empty, empty);
    }
    (leaves[0], path)
}

pub(super) fn check_withdrawal(state: &dyn LedgerView, bytes: &[u8], profile: Hash) {
    let tx = id(bytes);
    let pool = state
        .coin(&OutPoint {
            transaction: tx,
            index: 0,
        })
        .unwrap();
    assert_eq!(pool.value.atoms(), 40);
    assert_eq!(PoolState::decode(&pool.script).unwrap().count, 6);
    let coin = state
        .coin(&OutPoint {
            transaction: tx,
            index: 1,
        })
        .unwrap();
    let key = monario_wallet::Seed::from_bytes(&[0x44; 32])
        .unwrap()
        .pq_testnet_key(
            monario_address::Network::Test,
            profile,
            0,
            monario_wallet::Scope::External,
            0,
        )
        .unwrap();
    let recipient = key.address().key_commitment();
    assert_eq!(coin.script, [b"MPQO".as_slice(), &recipient].concat());
    assert_eq!(coin.value.atoms(), 41);

    // The normal PQ verifier must accept a signed spend of the withdrawn coin.
    use monario_pq_consensus::transaction_auth::{
        Authorization, Output as Payment, SpendInput, SpendTransaction, TransactionEffects,
    };
    let effects = TransactionEffects::new(
        vec![Payment {
            key_commitment: recipient,
            value_atoms: 40,
        }],
        1,
        10,
    )
    .unwrap();
    let authorization = Authorization::sign(key.signing_key(), profile, tx, 1, &effects).unwrap();
    let payment = SpendTransaction::new(
        vec![SpendInput {
            previous_transaction: tx,
            previous_index: 1,
            authorization,
        }],
        effects,
    )
    .unwrap()
    .encode()
    .unwrap();
    let context = || TransactionContext {
        height: 7,
        median_time_past: 0,
        state,
    };
    TestnetVerifier::new(profile)
        .unwrap()
        .verify(&payment, context())
        .unwrap();
    assert!(matches!(
        Verifier::new(profile, true).verify(bytes, context()),
        Err(Error::MissingInput)
    ));
    assert!(
        state
            .coin(&OutPoint {
                transaction: bytes[4..36].try_into().unwrap(),
                index: 0
            })
            .is_none()
    );
}

#[test]
fn pq_compact_state_survives_many_appends_and_rejects_repeated_nullifiers() {
    let mut state = PoolState::default();
    let mut leaves = Vec::new();
    let mut spent = Vec::new();
    for i in 0u32..40 {
        let leaf = id(&i.to_be_bytes());
        state.append(leaf).unwrap();
        leaves.push(leaf);
        assert_eq!(state.root(), root(leaves.clone()));
        let path = exclusion(&spent, leaf);
        state.mark(leaf, &path).unwrap();
        assert!(state.mark(leaf, &path).is_err());
        spent.push(leaf);
        state = PoolState::decode(&state.encode()).unwrap();
    }
}

use monario_wallet::{
    Network, Scope, Seed,
    pq_shielded::{PqShieldedRecipient, PqShieldedTestnetKey},
};

fn receiver(profile: Hash, owner: u32) -> PqShieldedTestnetKey {
    Seed::from_bytes(&[0x60 + owner as u8; 32])
        .unwrap()
        .pq_shielded_testnet_key(Network::Test, profile, 0, Scope::External, 0)
        .unwrap()
}

fn recipient(profile: Hash, owner: u32) -> PqShieldedRecipient {
    let address = receiver(profile, owner).shielded_address().unwrap();
    PqShieldedRecipient::decode(&address, Network::Test, profile).unwrap()
}

pub(super) fn deposit(
    store: &Store,
    profile: Hash,
    owner: u32,
    funding: monario_wallet::pq_shielded::DepositFunding<'_>,
) -> Vec<u8> {
    let sender = Seed::from_bytes(&[0x55; 32])
        .unwrap()
        .pq_shielded_testnet_outgoing_key(Network::Test, profile, 0)
        .unwrap();
    scan(store)
        .deposit(
            funding,
            &sender,
            &recipient(profile, owner),
            42,
            |request| helper("--prove-deposit", request).ok(),
        )
        .unwrap()
}

use monario_wallet::pq_shielded::PoolHistory as History;

fn scan(store: &Store) -> History {
    crate::pq_pool::scan(store).unwrap()
}

pub(super) fn spend(store: &Store, profile: Hash, payout: [u8; 48], height: u64) -> Vec<u8> {
    let history = scan(store);
    let (owner, position) = match height {
        3 => (0, 0),
        4 => (1, 1),
        5 => (1, 0),
        _ => unreachable!(),
    };
    let key = receiver(profile, owner);
    if height == 5 {
        let notes = history.recover(&key).unwrap();
        assert_eq!(notes.len(), 2);
        let position = notes[0].0;
        let destination = monario_address::pq::PqAddress::new(Network::Test, profile, payout)
            .unwrap()
            .encode();
        assert!(
            history
                .withdraw_notes(
                    &[(&key, position), (&key, position)],
                    &destination,
                    |_| panic!("duplicate")
                )
                .is_err()
        );
        return history
            .withdraw_notes(
                &[(&key, position), (&key, notes[1].0)],
                &destination,
                |request| helper("--prove-batch", request).ok(),
            )
            .unwrap();
    }
    let sender = Seed::from_bytes(&[0x60 + owner as u8; 32])
        .unwrap()
        .pq_shielded_testnet_outgoing_key(Network::Test, profile, 0)
        .unwrap();
    history
        .send_private(
            &key,
            position,
            &sender,
            [(&recipient(profile, 0), 20), (&recipient(profile, 1), 21)],
            |request| helper("--export-bridge", request).ok(),
        )
        .unwrap()
}

pub(super) fn check_recovery(store: &Store, profile: Hash, expected: u64) {
    let (history, origins) = crate::pq_pool::scan_indexed(store).unwrap();
    assert_eq!(
        origins
            .iter()
            .map(|(height, _)| *height)
            .collect::<Vec<_>>(),
        [2, 3, 4, 4, 5, 5]
    );
    let amount = |owner: u8| {
        history
            .account_balance(
                &Seed::from_bytes(&[0x60 + owner; 32]).unwrap(),
                Network::Test,
                profile,
                0,
                1,
                0,
            )
            .unwrap()
    };
    assert_eq!(amount(2), 0);
    assert_eq!(
        (amount(0), amount(1)),
        if expected == 40 { (40, 0) } else { (40, 42) }
    );
    let coin = store
        .chain()
        .unwrap()
        .ledger()
        .coin(&OutPoint {
            transaction: history.tip(),
            index: 0,
        })
        .unwrap();
    assert_eq!(coin.value.atoms(), expected);
    assert_eq!(
        PoolState::decode(&coin.script).unwrap().root(),
        root(history.leaves())
    );
}

pub(super) fn check_wallet_scan(
    store: &Store,
    profile: Hash,
    expected: u64,
    wallet: &monario_wallet::storage::WalletStore,
) {
    use monario_wallet_scan::{
        Limits,
        pq::{Scanner, WatchAccount},
    };
    let seed = Seed::from_bytes(&[0x44; 32]).unwrap();
    let watch = WatchAccount::from_seed(&seed, Network::Test, profile, 0, 1, 0).unwrap();
    let mut scanner = Scanner::new(
        store,
        Network::Test,
        vec![watch],
        Limits {
            accounts: 1,
            transparent_addresses: 1,
            unspent_coins: 100,
            unspent_notes: 10,
        },
    )
    .unwrap();
    let private_seed = Seed::from_bytes(&[0x61; 32]).unwrap();
    scanner.watch_private(&private_seed, 0, 1, 0).unwrap();
    if expected == 41 {
        assert_eq!(scanner.sync(store, 5).unwrap().height, 5);
        assert!(scanner.private_receipts(store).is_err());
        let progress = scanner.sync(store, 1).unwrap();
        assert!(progress.complete && !progress.restarted);
        scanner.save_cache(wallet, store).unwrap();
    } else {
        assert!(scanner.restore_cache(wallet, store).unwrap());
        assert!(scanner.private_receipts(store).is_err());
        let progress = scanner.sync(store, 7).unwrap();
        assert!(progress.complete && progress.restarted);
    }
    let private = scanner
        .private_receipts(store)
        .unwrap()
        .map(|r| r.0)
        .sum::<u64>();
    assert_eq!(private, if expected == 41 { 0 } else { 42 });
    assert_eq!(
        scanner.balance(store, 0).unwrap().spendable.atoms(),
        expected
    );
}

pub(super) fn check_reorg(mut store: Store, now: u64, profile: Hash) {
    let chain = store.chain().unwrap();
    let old = chain.tip();
    let mut parent = chain.ancestor(old, 5).unwrap();
    let detached = store.stored_block(old).unwrap();
    let old_tx = id(&detached.transactions[1]);
    for offset in 1..=2 {
        let template = store
            .chain()
            .unwrap()
            .build_template(parent, now + offset, now, vec![], |plan| {
                monario_pq_consensus::transaction_auth::encode_coinbase(
                    plan.height,
                    plan.miner_maximum.atoms(),
                    [0x88; 48],
                )
                .map_err(|_| monario_chain::Error::Coinbase)
            })
            .unwrap();
        let work = super::Work::new(
            &store,
            monario_chain::Block {
                header: template.block.header.clone(),
                transactions: template.block.transactions.clone(),
            },
            template.pow_seed,
        )
        .unwrap();
        let mut miner =
            super::cpu::Miner::new(&work, 0, 4096, monario_randomx::Mode::Interpreter).unwrap();
        let mut block = template.block;
        let super::cpu::Batch::Found(solution) = miner
            .search_batch(4096, &std::sync::atomic::AtomicBool::new(false))
            .unwrap()
        else {
            panic!("fork mining failed")
        };
        block.header.nonce = solution.nonce;
        parent = store.submit(block, now).unwrap().id;
    }
    let chain = store.chain().unwrap();
    assert_eq!(chain.tip(), parent);
    assert!(
        chain
            .ledger()
            .coin(&OutPoint {
                transaction: old_tx,
                index: 1
            })
            .is_none()
    );
    check_recovery(&store, profile, 82);
    chain
        .verifier()
        .verify(
            &detached.transactions[1],
            TransactionContext {
                height: 8,
                median_time_past: chain.median_time_past(),
                state: chain.ledger(),
            },
        )
        .expect("reorg must restore the pre-withdrawal nullifier root");
}

#[test]
#[ignore = "requires compiled local spend-membership prover"]
fn pq_batch_three_and_four_notes() {
    let profile = [7; 32];
    let keys = (0..4).map(|i| receiver(profile, i)).collect::<Vec<_>>();
    let sender = Seed::from_bytes(&[55; 32])
        .unwrap()
        .pq_shielded_testnet_outgoing_key(Network::Test, profile, 0)
        .unwrap();
    let destination = monario_address::pq::PqAddress::new(Network::Test, profile, [42; 48])
        .unwrap()
        .encode();
    let mut history = History::default();
    // Synthetic encrypted records exercise proof sizes, not deposit admission.
    for amount in 1..=4 {
        let prefix = history
            .deposit_prefix(
                &sender,
                &recipient(profile, amount as u32 - 1),
                amount,
                |_| Some(vec![1]),
            )
            .unwrap();
        history
            .apply_verified(&[b"MPD4".as_slice(), &prefix, b"MPST"].concat())
            .unwrap();
    }
    assert!(
        history
            .withdraw_notes(&[(&keys[0], 0), (&keys[0], 1)], &destination, |_| panic!(
                "wrong key"
            ))
            .is_err()
    );
    for count in [3, 4] {
        let positions = (0..count).map(|i| (&keys[i], i as u32)).collect::<Vec<_>>();
        let tx = history
            .withdraw_notes(&positions, &destination, |request| {
                prove("--prove-batch", request)
            })
            .unwrap();
        let (offset, paths, end) = monario_wallet::pq_shielded::batch_layout(&tx).unwrap();
        assert_eq!(end, tx.len());
        let mut request = [
            profile.as_slice(),
            &root(history.leaves()),
            &tx[4..offset],
            &tx[offset + 4..paths],
        ]
        .concat();
        assert_eq!(helper("--verify-batch", &request).unwrap(), b"verified\n");
        request[104] ^= 1;
        assert!(helper("--verify-batch", &request).is_err());
    }
}
