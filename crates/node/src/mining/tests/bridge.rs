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
    assert_eq!(pool.value.atoms(), 61);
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
    assert_eq!(coin.value.atoms(), 20);

    // The normal PQ verifier must accept a signed spend of the withdrawn coin.
    use monario_pq_consensus::transaction_auth::{
        Authorization, Output as Payment, SpendInput, SpendTransaction, TransactionEffects,
    };
    let effects = TransactionEffects::new(
        vec![Payment {
            key_commitment: recipient,
            value_atoms: 19,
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
        5 => (1, 3),
        _ => unreachable!(),
    };
    let key = receiver(profile, owner);
    if height == 5 {
        let destination = monario_address::pq::PqAddress::new(Network::Test, profile, payout)
            .unwrap()
            .encode();
        return history
            .withdraw_note(&key, position, &destination, |request| {
                helper("--export-exit", request).ok()
            })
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
    let history = scan(store);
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
        if expected == 61 { (40, 21) } else { (40, 42) }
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

pub(super) fn check_transparent_scan(store: &Store, profile: Hash, expected: u64) {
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
            unspent_notes: 1,
        },
    )
    .unwrap();
    assert!(scanner.sync(store, 10).unwrap().complete);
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
