//! Public seeds/addresses, fixed zero nonces and synthetic external root metadata.
//! No listener, network activation or nonce search occurs.
use super::*;
use crate::tests::{REAL, append, clock, node, open, raw, root};
use monario_address::TransparentReceiver;
use monario_chain::transactions::{
    TransactionContext, TransactionError, TransactionVerifier, VerifiedTransaction,
};

#[cfg(feature = "pq-testnet")]
#[test]
fn pq_testnet_profile_rejects_legacy_transparent_and_shielded_transactions() {
    let verifier =
        monario_pq_consensus::transaction_auth::TestnetVerifier::new([0x5a; 32]).unwrap();
    for legacy in [
        include_bytes!("../../../v6/tests/fixtures/signed-v6.bin").as_slice(),
        include_bytes!("../../../v6/tests/fixtures/private-v6.bin").as_slice(),
    ] {
        assert!(verifier.transaction_length(legacy).is_err());
        assert!(verifier.transaction_references(legacy).is_err());
    }
}

struct ForwardingVerifier;

impl TransactionVerifier for ForwardingVerifier {
    fn transaction_length(&self, bytes: &[u8]) -> Result<usize, TransactionError> {
        V6Verifier.transaction_length(bytes)
    }
    fn transaction_references(
        &self,
        bytes: &[u8],
    ) -> Result<Vec<monario_chain::ledger::OutPoint>, TransactionError> {
        V6Verifier.transaction_references(bytes)
    }
    fn verify(
        &self,
        bytes: &[u8],
        context: TransactionContext<'_>,
    ) -> Result<VerifiedTransaction, TransactionError> {
        V6Verifier.verify(bytes, context)
    }
    fn block_commitment(
        &self,
        parent_commitment: [u8; 32],
        height: u64,
        transactions: &[([u8; 32], [u8; 32])],
    ) -> Result<[u8; 32], TransactionError> {
        V6Verifier.block_commitment(parent_commitment, height, transactions)
    }
    fn block_commitment_with_state(
        &self,
        parent_commitment: [u8; 32],
        height: u64,
        transactions: &[([u8; 32], [u8; 32])],
        state_root: [u8; 32],
    ) -> Result<[u8; 32], TransactionError> {
        V6Verifier.block_commitment_with_state(parent_commitment, height, transactions, state_root)
    }
}

fn address() -> String {
    Address::new(
        Network::Regtest,
        Receiver::Transparent(TransparentReceiver::PublicKeyHash([7; 20])),
    )
    .encode()
}
fn prepare(n: &mut Node, timestamp: u32) -> Prepared {
    n.prepare_work(
        Request {
            address: &address(),
            network: Network::Regtest,
            timestamp: u64::from(timestamp),
            extra_data: b"public offline fixture",
        },
        clock(0),
    )
    .unwrap()
}

#[test]
fn verifier_generic_node_builds_and_submits_mined_work() {
    let _guard = REAL.lock().unwrap();
    let dir = crate::tests::private_tempdir();
    let mut config = crate::tests::config();
    config.initial_bits = 0x207f_ffff;
    config.pow_limit_bits = 0x207f_ffff;
    let store = DurableChain::open(
        &dir.path().join("generic.sqlite"),
        config,
        root(),
        ForwardingVerifier,
        1_000_000,
    )
    .unwrap();
    let mut node = Node::new(
        store,
        crate::Limits {
            peers: 4,
            receive_bytes: 1_000_000,
            send_bytes: 1_000_000,
            messages_per_window: 128,
            bytes_per_window: 2_000_000,
            tx_checks_per_window: 16,
        },
        mempool::Limits {
            transactions: 100,
            bytes: 1_000_000,
            inputs: 1000,
            minimum_fee: monario_monetary::Amount::ZERO,
        },
    )
    .unwrap();
    let receiver = match Address::decode(&address(), Network::Regtest)
        .unwrap()
        .receiver()
    {
        Receiver::Transparent(receiver) => receiver,
        Receiver::Private(_) => unreachable!(),
    };
    let prepared = node
        .prepare_work_with_coinbase(1105, clock(0), 34, |plan| {
            coinbase::encode(plan, receiver, b"generic verifier fixture")
                .map_err(|_| monario_chain::Error::Coinbase)
        })
        .unwrap();
    let work = prepared.work;
    let randomx = monario_randomx::Verifier::new(&work.seed()).unwrap();
    let mut miner = cpu::Miner::with_verifier(&work, 0, 4096, randomx).unwrap();
    let solution = miner
        .search_batch(4096, &std::sync::atomic::AtomicBool::new(false))
        .unwrap();
    let nonce = match solution {
        cpu::Batch::Found(solution) => solution.nonce,
        cpu::Batch::Exhausted => panic!("easy target must produce a bounded fixture solution"),
        cpu::Batch::Pending | cpu::Batch::Cancelled => {
            panic!("bounded mining batch did not complete")
        }
    };
    let accepted = node.submit_work(&work, nonce, clock(0)).unwrap();
    let id = match accepted {
        Submitted::Accepted(accepted) => accepted.id,
        Submitted::AlreadyKnown(id) => id,
    };
    assert_eq!(node.source().chain().unwrap().tip(), id);
}

#[cfg(feature = "pq-testnet")]
#[test]
fn pq_testnet_verifier_mines_and_commits_a_pq_spend() {
    let _guard = REAL.lock().unwrap();
    let dir = crate::tests::private_tempdir();
    let path = dir.path().join("pq-testnet.sqlite");
    let mut config = crate::tests::config();
    config.initial_bits = 0x207f_ffff;
    config.pow_limit_bits = 0x207f_ffff;
    config.coinbase_maturity = 1;
    let placeholder =
        monario_pq_consensus::transaction_auth::TestnetVerifier::new([9; 32]).unwrap();
    let initialized =
        DurableChain::open(&path, config.clone(), root(), placeholder, 1_000_000).unwrap();
    let profile = initialized.chain().unwrap().validation_profile();
    drop(initialized);
    let verifier = monario_pq_consensus::transaction_auth::TestnetVerifier::new(profile).unwrap();
    let store = DurableChain::open(&path, config, root(), verifier, 1_000_000).unwrap();
    let mut node = Node::new(
        store,
        crate::Limits {
            peers: 4,
            receive_bytes: 1_000_000,
            send_bytes: 1_000_000,
            messages_per_window: 128,
            bytes_per_window: 2_000_000,
            tx_checks_per_window: 16,
        },
        mempool::Limits {
            transactions: 100,
            bytes: 1_000_000,
            inputs: 1000,
            minimum_fee: monario_monetary::Amount::ZERO,
        },
    )
    .unwrap();
    let wallet_seed = monario_wallet::Seed::from_bytes(&[0x33; 32]).unwrap();
    let receive_key = wallet_seed
        .pq_testnet_key(
            Network::Test,
            profile,
            0,
            monario_wallet::Scope::External,
            0,
        )
        .unwrap();
    let receiver_commitment = receive_key.address().key_commitment();
    let prepared = node
        .prepare_work_with_coinbase(1105, clock(0), 0, |plan| {
            monario_pq_consensus::transaction_auth::encode_coinbase(
                plan.height,
                plan.miner_maximum.atoms(),
                receiver_commitment,
            )
            .map_err(|_| monario_chain::Error::Coinbase)
        })
        .unwrap();
    let work = prepared.work;
    let randomx = monario_randomx::Verifier::new(&work.seed()).unwrap();
    let mut miner = cpu::Miner::with_verifier(&work, 0, 4096, randomx).unwrap();
    let nonce = match miner
        .search_batch(4096, &std::sync::atomic::AtomicBool::new(false))
        .unwrap()
    {
        cpu::Batch::Found(solution) => solution.nonce,
        cpu::Batch::Exhausted => panic!("easy target must produce a bounded fixture solution"),
        cpu::Batch::Pending | cpu::Batch::Cancelled => {
            panic!("bounded mining batch did not complete")
        }
    };
    let accepted = node.submit_work(&work, nonce, clock(0)).unwrap();
    let id = match accepted {
        Submitted::Accepted(accepted) => accepted.id,
        Submitted::AlreadyKnown(id) => id,
    };
    assert_eq!(node.source().chain().unwrap().tip(), id);
    let block = node.source().stored_block(id).unwrap();
    let chain = node.source().chain().unwrap();
    let coinbase = chain
        .verifier()
        .verify(
            &block.transactions[0],
            TransactionContext {
                height: 1,
                median_time_past: root().timestamp,
                state: chain.ledger(),
            },
        )
        .unwrap();
    let coin = chain
        .ledger()
        .coin(&monario_chain::ledger::OutPoint {
            transaction: coinbase.id,
            index: 0,
        })
        .unwrap();
    assert_eq!(
        coin.script,
        [b"MPQO".as_slice(), &receiver_commitment].concat()
    );

    let previous_transaction = coinbase.id;
    let previous_value = coin.value.atoms();
    let watch_account = monario_wallet_scan::pq::WatchAccount::from_seed(
        &wallet_seed,
        Network::Test,
        profile,
        0,
        1,
        1,
    )
    .unwrap();
    let mut scanner = monario_wallet_scan::pq::Scanner::new(
        node.source(),
        Network::Test,
        vec![watch_account],
        monario_wallet_scan::Limits {
            accounts: 1,
            transparent_addresses: 2,
            unspent_coins: 100,
            unspent_notes: 1,
        },
    )
    .unwrap();
    assert!(scanner.sync(node.source(), 10).unwrap().complete);
    let password = monario_wallet::storage::Password::from_bytes(
        b"public PQ transaction construction fixture password",
    )
    .unwrap();
    let mut wallet = monario_wallet::storage::WalletStore::create(
        &monario_wallet::storage::WalletDirectory::open(dir.path()).unwrap(),
        "pq-wallet",
        wallet_seed,
        Network::Test,
        &password,
    )
    .unwrap();
    let recipient_seed = monario_wallet::Seed::from_bytes(&[0x44; 32]).unwrap();
    let recipient = recipient_seed
        .pq_testnet_key(
            Network::Test,
            profile,
            0,
            monario_wallet::Scope::External,
            0,
        )
        .unwrap();
    let payment = scanner
        .construct_payment(
            node.source(),
            &mut wallet,
            0,
            &recipient.address().encode(),
            previous_value - 1_000,
            100,
            10,
        )
        .unwrap();
    assert_eq!(payment.change_atoms, 900);
    let transaction_bytes = payment.expose_bytes().to_vec();
    assert_eq!(
        wallet.reservations().unwrap()[&payment.reservation].expose_transaction(),
        Some(transaction_bytes.as_slice())
    );
    assert_eq!(wallet.account_progress().unwrap()[&0].pq_internal, 1);
    assert!(matches!(
        scanner.construct_payment(
            node.source(),
            &mut wallet,
            0,
            &recipient.address().encode(),
            previous_value - 1_000,
            100,
            10,
        ),
        Err(monario_wallet_scan::pq::BuildError::InsufficientFunds)
    ));
    let wallet_checkpoint = payment.checkpoint;
    drop(wallet);
    let wallet_directory = monario_wallet::storage::WalletDirectory::open(dir.path()).unwrap();
    let wallet = monario_wallet::storage::WalletStore::open(
        &wallet_directory,
        "pq-wallet",
        &password,
        wallet_checkpoint,
    )
    .unwrap();
    assert_eq!(
        wallet.reservations().unwrap()[&payment.reservation].expose_transaction(),
        Some(transaction_bytes.as_slice())
    );
    let private = include_bytes!("../../../v6/tests/fixtures/private-v6.bin");
    let mut altered = transaction_bytes.clone();
    *altered.last_mut().unwrap() ^= 1;
    for invalid in [
        private.to_vec(),
        [transaction_bytes.as_slice(), private.as_slice()].concat(),
        altered,
    ] {
        assert!(matches!(
            node.submit_transaction(invalid, clock(1)),
            Err(crate::Error::Transaction)
        ));
        assert!(node.mempool().is_empty());
        assert_eq!(node.source().chain().unwrap().tip(), id);
    }
    let transaction_id = node
        .submit_transaction(transaction_bytes.clone(), clock(1))
        .unwrap();
    assert_eq!(transaction_id, payment.id);
    let prepared = node
        .prepare_work_with_coinbase(1106, clock(1), 0, |plan| {
            monario_pq_consensus::transaction_auth::encode_coinbase(
                plan.height,
                plan.miner_maximum.atoms(),
                receiver_commitment,
            )
            .map_err(|_| monario_chain::Error::Coinbase)
        })
        .unwrap();
    assert_eq!(prepared.selection.transactions, [transaction_bytes.clone()]);
    let work = prepared.work;
    let randomx = monario_randomx::Verifier::new(&work.seed()).unwrap();
    let mut miner = cpu::Miner::with_verifier(&work, 0, 4096, randomx).unwrap();
    let nonce = match miner
        .search_batch(4096, &std::sync::atomic::AtomicBool::new(false))
        .unwrap()
    {
        cpu::Batch::Found(solution) => solution.nonce,
        cpu::Batch::Exhausted => panic!("easy target must produce a bounded fixture solution"),
        cpu::Batch::Pending | cpu::Batch::Cancelled => {
            panic!("bounded mining batch did not complete")
        }
    };
    let accepted = node.submit_work(&work, nonce, clock(1)).unwrap();
    let id = match accepted {
        Submitted::Accepted(accepted) => accepted.id,
        Submitted::AlreadyKnown(id) => id,
    };
    let block = node.source().stored_block(id).unwrap();
    assert!(block.transactions.contains(&transaction_bytes));
    let chain = node.source().chain().unwrap();
    assert!(
        chain
            .ledger()
            .coin(&monario_chain::ledger::OutPoint {
                transaction: previous_transaction,
                index: 0,
            })
            .is_none()
    );
    let received = chain
        .ledger()
        .coin(&monario_chain::ledger::OutPoint {
            transaction: transaction_id,
            index: 0,
        })
        .unwrap();
    assert_eq!(received.value.atoms(), previous_value - 1_000);
    assert_eq!(
        received.script,
        [b"MPQO".as_slice(), &recipient.address().key_commitment()].concat()
    );
    assert!(scanner.sync(node.source(), 10).unwrap().complete);
    let balance = scanner.balance(node.source(), 0).unwrap();
    let second_coinbase = chain
        .verifier()
        .verify(
            &block.transactions[0],
            TransactionContext {
                height: 2,
                median_time_past: chain.median_time_past(),
                state: chain.ledger(),
            },
        )
        .unwrap();
    assert_eq!(
        balance.spendable.atoms(),
        900 + second_coinbase.outputs[0].value.atoms()
    );
    assert!(matches!(
        node.submit_transaction(transaction_bytes, clock(2)),
        Err(crate::Error::Transaction)
    ));
    assert!(node.mempool().is_empty());
    assert_eq!(node.source().chain().unwrap().tip(), id);
}
#[cfg(feature = "pq-testnet")]
#[test]
fn pq_testnet_nodes_sync_mined_block_over_pq_only_transport() {
    use crate::transport::{PqIdentity, PqPeerTarget, PqTcpConfig, PqTcpDriver, pq_tls};
    use std::{
        net::{SocketAddr, TcpListener},
        sync::{Arc, atomic::Ordering},
        thread,
    };

    let _guard = REAL.lock().unwrap();
    let left_dir = crate::tests::private_tempdir();
    let right_dir = crate::tests::private_tempdir();
    let left_path = left_dir.path().join("pq-testnet.sqlite");
    let right_path = right_dir.path().join("pq-testnet.sqlite");
    let mut config = crate::tests::config();
    config.initial_bits = 0x207f_ffff;
    config.pow_limit_bits = 0x207f_ffff;
    config.coinbase_maturity = 1;
    let placeholder =
        monario_pq_consensus::transaction_auth::TestnetVerifier::new([9; 32]).unwrap();
    let initialized =
        DurableChain::open(&left_path, config.clone(), root(), placeholder, 1_000_000).unwrap();
    let profile = initialized.chain().unwrap().validation_profile();
    drop(initialized);
    let placeholder =
        monario_pq_consensus::transaction_auth::TestnetVerifier::new([9; 32]).unwrap();
    drop(DurableChain::open(&right_path, config.clone(), root(), placeholder, 1_000_000).unwrap());
    let limits = crate::Limits {
        peers: 4,
        receive_bytes: 1_000_000,
        send_bytes: 1_000_000,
        messages_per_window: 128,
        bytes_per_window: 2_000_000,
        tx_checks_per_window: 16,
    };
    let pool_limits = mempool::Limits {
        transactions: 100,
        bytes: 1_000_000,
        inputs: 1000,
        minimum_fee: monario_monetary::Amount::ZERO,
    };
    let left_identity = PqIdentity::generate().unwrap();
    let right_identity = PqIdentity::generate().unwrap();
    let reservation = TcpListener::bind("127.0.0.1:0").unwrap();
    let listen: SocketAddr = reservation.local_addr().unwrap();
    drop(reservation);
    let left_driver = PqTcpDriver::new(PqTcpConfig {
        consensus_profile: profile,
        listen: Some(listen),
        connect: Vec::new(),
    })
    .unwrap();
    let right_driver = PqTcpDriver::new(PqTcpConfig {
        consensus_profile: profile,
        listen: None,
        connect: vec![PqPeerTarget {
            address: listen,
            peer_id: left_identity.peer_id(),
            certificate_fingerprint: pq_tls::certificate_fingerprint(&left_identity).unwrap(),
        }],
    })
    .unwrap();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let left_stop = Arc::clone(&stop);
    let right_stop = Arc::clone(&stop);
    let spend_seed = monario_wallet::Seed::from_bytes(&[0x33; 32]).unwrap();
    let spend_key = spend_seed
        .pq_testnet_key(
            Network::Test,
            profile,
            0,
            monario_wallet::Scope::External,
            0,
        )
        .unwrap();
    let receiver_commitment = spend_key.address().key_commitment();
    let right_caught_up = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let left_right_caught_up = Arc::clone(&right_caught_up);
    let left_config = config.clone();
    let left_thread = thread::spawn(move || {
        let verifier =
            monario_pq_consensus::transaction_auth::TestnetVerifier::new(profile).unwrap();
        let store =
            DurableChain::open(&left_path, left_config, root(), verifier, 1_000_000).unwrap();
        let left_node = Node::new(store, limits.clone(), pool_limits.clone()).unwrap();
        let mut node = left_node;
        let mut spent_transaction = None;
        let result = left_driver.run_with(&mut node, &left_identity, &left_stop, |node, clock| {
            let height = node
                .source()
                .chain()
                .map_err(|_| crate::Error::Storage)?
                .height();
            if height == 0 {
                let work = node
                    .prepare_work_with_coinbase(clock.unix_seconds, clock, 0, |plan| {
                        monario_pq_consensus::transaction_auth::encode_coinbase(
                            plan.height,
                            plan.miner_maximum.atoms(),
                            receiver_commitment,
                        )
                        .map_err(|_| monario_chain::Error::Coinbase)
                    })
                    .map_err(|_| crate::Error::Mining)?
                    .work;
                let verifier = monario_randomx::Verifier::new(&work.seed())
                    .map_err(|_| crate::Error::Mining)?;
                let mut miner = cpu::Miner::with_verifier(&work, 0, 4096, verifier)
                    .map_err(|_| crate::Error::Mining)?;
                let nonce = match miner
                    .search_batch(4096, &left_stop)
                    .map_err(|_| crate::Error::Mining)?
                {
                    cpu::Batch::Found(solution) => solution.nonce,
                    cpu::Batch::Exhausted | cpu::Batch::Pending | cpu::Batch::Cancelled => {
                        return Err(crate::Error::Mining);
                    }
                };
                node.submit_work(&work, nonce, clock)
                    .map_err(|_| crate::Error::Mining)?;
            } else if height == 1
                && spent_transaction.is_none()
                && left_right_caught_up.load(Ordering::Acquire)
            {
                use monario_chain::transactions::{TransactionContext, TransactionVerifier};
                let chain = node.source().chain().map_err(|_| crate::Error::Storage)?;
                let tip = chain.tip();
                let block = node
                    .source()
                    .stored_block(tip)
                    .map_err(|_| crate::Error::Storage)?;
                let coinbase = block.transactions.first().ok_or(crate::Error::Mining)?;
                let verifier =
                    monario_pq_consensus::transaction_auth::TestnetVerifier::new(profile)
                        .map_err(|_| crate::Error::Mining)?;
                let verified = verifier
                    .verify(
                        coinbase,
                        TransactionContext {
                            height: 1,
                            median_time_past: chain.median_time_past(),
                            state: chain.ledger(),
                        },
                    )
                    .map_err(|_| crate::Error::Mining)?;
                let previous_value = verified
                    .outputs
                    .first()
                    .ok_or(crate::Error::Mining)?
                    .value
                    .atoms();
                let effects = monario_pq_consensus::transaction_auth::TransactionEffects::new(
                    vec![monario_pq_consensus::transaction_auth::Output {
                        key_commitment: receiver_commitment,
                        value_atoms: previous_value
                            .checked_sub(100)
                            .ok_or(crate::Error::Mining)?,
                    }],
                    100,
                    10,
                )
                .map_err(|_| crate::Error::Mining)?;
                let authorization = monario_pq_consensus::transaction_auth::Authorization::sign(
                    spend_key.signing_key(),
                    profile,
                    verified.id,
                    0,
                    &effects,
                )
                .map_err(|_| crate::Error::Mining)?;
                let transaction = monario_pq_consensus::transaction_auth::SpendTransaction::new(
                    vec![monario_pq_consensus::transaction_auth::SpendInput {
                        previous_transaction: verified.id,
                        previous_index: 0,
                        authorization,
                    }],
                    effects,
                )
                .map_err(|_| crate::Error::Mining)?;
                let transaction = transaction.encode().map_err(|_| crate::Error::Mining)?;
                let transaction_id =
                    monario_pq_consensus::transaction_auth::SpendTransaction::decode(&transaction)
                        .and_then(|transaction| transaction.id())
                        .map_err(|_| crate::Error::Mining)?;
                node.submit_transaction(transaction, clock)
                    .map_err(|_| crate::Error::Mining)?;
                let work = node
                    .prepare_work_with_coinbase(clock.unix_seconds, clock, 0, |plan| {
                        monario_pq_consensus::transaction_auth::encode_coinbase(
                            plan.height,
                            plan.miner_maximum.atoms(),
                            receiver_commitment,
                        )
                        .map_err(|_| monario_chain::Error::Coinbase)
                    })
                    .map_err(|_| crate::Error::Mining)?
                    .work;
                let verifier = monario_randomx::Verifier::new(&work.seed())
                    .map_err(|_| crate::Error::Mining)?;
                let mut miner = cpu::Miner::with_verifier(&work, 0, 4096, verifier)
                    .map_err(|_| crate::Error::Mining)?;
                let nonce = match miner
                    .search_batch(4096, &left_stop)
                    .map_err(|_| crate::Error::Mining)?
                {
                    cpu::Batch::Found(solution) => solution.nonce,
                    cpu::Batch::Exhausted | cpu::Batch::Pending | cpu::Batch::Cancelled => {
                        return Err(crate::Error::Mining);
                    }
                };
                node.submit_work(&work, nonce, clock)
                    .map_err(|_| crate::Error::Mining)?;
                spent_transaction = Some(transaction_id);
            }
            Ok(())
        });
        let height = node.source().chain().unwrap().height();
        result.map(|()| (height, spent_transaction))
    });
    let watch_seed = monario_wallet::Seed::from_bytes(&[0x33; 32]).unwrap();
    let watch_account = monario_wallet_scan::pq::WatchAccount::from_seed(
        &watch_seed,
        Network::Test,
        profile,
        0,
        1,
        0,
    )
    .unwrap();
    let right_thread = thread::spawn(move || {
        let verifier =
            monario_pq_consensus::transaction_auth::TestnetVerifier::new(profile).unwrap();
        let store = DurableChain::open(&right_path, config, root(), verifier, 1_000_000).unwrap();
        let right_node = Node::new(store, limits, pool_limits).unwrap();
        let mut node = right_node;
        let result = right_driver.run_with(&mut node, &right_identity, &right_stop, |node, _| {
            let chain = node.source().chain().map_err(|_| crate::Error::Storage)?;
            if chain.height() >= 1 {
                right_caught_up.store(true, Ordering::Release);
            }
            if chain.height() >= 2 {
                right_stop.store(true, Ordering::Release);
            }
            Ok(())
        });
        let height = node.source().chain().unwrap().height();
        let chain = node.source().chain().unwrap();
        let mut scanner = monario_wallet_scan::pq::Scanner::new(
            node.source(),
            Network::Test,
            vec![watch_account],
            monario_wallet_scan::Limits {
                accounts: 1,
                transparent_addresses: 1,
                unspent_coins: 100,
                unspent_notes: 1,
            },
        )
        .unwrap();
        let progress = scanner.sync(node.source(), 10).unwrap();
        assert!(
            progress.complete,
            "wallet scanner did not reach validated tip"
        );
        let balance = scanner.balance(node.source(), 0).unwrap();
        assert_eq!(balance.immature_coinbase.atoms(), 0);
        let block = node.source().stored_block(chain.tip()).unwrap();
        let received_coin = block
            .transactions
            .iter()
            .find(|raw| raw.starts_with(b"MPST"))
            .and_then(|raw| {
                monario_pq_consensus::transaction_auth::SpendTransaction::decode(raw)
                    .and_then(|transaction| transaction.id())
                    .ok()
            })
            .and_then(|transaction| {
                chain.ledger().coin(&monario_chain::ledger::OutPoint {
                    transaction,
                    index: 0,
                })
            })
            .cloned();
        let received = received_coin
            .as_ref()
            .is_some_and(|coin| coin.script == [b"MPQO".as_slice(), &receiver_commitment].concat());
        let coinbase = chain
            .verifier()
            .verify(
                block.transactions.first().unwrap(),
                TransactionContext {
                    height: 2,
                    median_time_past: chain.median_time_past(),
                    state: chain.ledger(),
                },
            )
            .unwrap();
        assert_eq!(
            balance.spendable.atoms(),
            coinbase.outputs[0].value.atoms() + received_coin.unwrap().value.atoms(),
            "wallet scanner did not report validated mining and spend outputs"
        );
        result.map(|()| (height, received))
    });
    let (left_height, spent_transaction) = left_thread.join().unwrap().unwrap();
    let (right_height, received) = right_thread.join().unwrap().unwrap();
    assert_eq!(left_height, 2);
    assert_eq!(right_height, 2);
    assert!(spent_transaction.is_some());
    assert!(received, "peer did not persist the relayed PQ spend output");
}

#[cfg(feature = "pq-testnet")]
mod bridge;

#[cfg(feature = "pq-testnet")]
#[test]
fn pq_testnet_node_process_worker() {
    use crate::transport::{PqIdentity, PqPeerTarget, PqTcpConfig, PqTcpDriver, pq_tls};
    use std::{
        fs,
        net::SocketAddr,
        path::PathBuf,
        sync::{Arc, atomic::Ordering},
    };

    let Ok(role) = std::env::var("MONAR_PQ_NODE_PROCESS_ROLE") else {
        return;
    };
    let bridge_mode = std::env::var("MONAR_PQ_BRIDGE_TEST").as_deref() == Ok("yes");
    let mut last_spend = 0;
    let dir = PathBuf::from(std::env::var_os("MONAR_PQ_NODE_PROCESS_DIR").unwrap());
    let profile_path = PathBuf::from(std::env::var_os("MONAR_PQ_NODE_PROCESS_PROFILE").unwrap());
    let profile: [u8; 32] = fs::read(profile_path).unwrap().try_into().unwrap();
    let address: SocketAddr = std::env::var("MONAR_PQ_NODE_PROCESS_ADDRESS")
        .unwrap()
        .parse()
        .unwrap();
    let identity = PqIdentity::generate().unwrap();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let driver = if role == "left" {
        let fingerprint = pq_tls::certificate_fingerprint(&identity).unwrap();
        let mut public_pins = identity.peer_id().to_vec();
        public_pins.extend(fingerprint);
        fs::write(
            std::env::var_os("MONAR_PQ_NODE_PROCESS_PINS").unwrap(),
            public_pins,
        )
        .unwrap();
        PqTcpDriver::new(PqTcpConfig {
            consensus_profile: profile,
            listen: Some(address),
            connect: Vec::new(),
        })
        .unwrap()
    } else {
        assert_eq!(role, "right");
        let pins: [u8; 64] = fs::read(std::env::var_os("MONAR_PQ_NODE_PROCESS_PINS").unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        PqTcpDriver::new(PqTcpConfig {
            consensus_profile: profile,
            listen: None,
            connect: vec![PqPeerTarget {
                address,
                peer_id: pins[..32].try_into().unwrap(),
                certificate_fingerprint: pins[32..].try_into().unwrap(),
            }],
        })
        .unwrap()
    };
    let mut config = crate::tests::config();
    config.initial_bits = 0x207f_ffff;
    config.pow_limit_bits = 0x207f_ffff;
    config.coinbase_maturity = 1;
    if bridge_mode {
        config.limits.block_bytes = 950_000;
        config.limits.transaction_bytes = 900_000;
        config.limits.script_bytes = 1200;
    }
    let verifier = bridge::Verifier::new(profile, bridge_mode);
    let store = DurableChain::open(
        &dir.join("chain.sqlite"),
        config,
        root(),
        verifier,
        1_000_000,
    )
    .unwrap();
    let mut node = Node::new(
        store,
        crate::Limits {
            peers: 4,
            receive_bytes: 2_000_000,
            send_bytes: 2_000_000,
            messages_per_window: 128,
            bytes_per_window: 2_000_000,
            tx_checks_per_window: 16,
        },
        mempool::Limits {
            transactions: 100,
            bytes: 1_000_000,
            inputs: 1000,
            minimum_fee: monario_monetary::Amount::ZERO,
        },
    )
    .unwrap();
    let stop_on_file = stop.clone();
    let mining_stop = stop.clone();
    let stop_path = PathBuf::from(std::env::var_os("MONAR_PQ_NODE_PROCESS_STOP").unwrap());
    let result_path = PathBuf::from(std::env::var_os("MONAR_PQ_NODE_PROCESS_RESULT").unwrap());
    let seed = monario_wallet::Seed::from_bytes(&[0x33; 32]).unwrap();
    let payout = seed
        .pq_testnet_key(
            Network::Test,
            profile,
            0,
            monario_wallet::Scope::External,
            0,
        )
        .unwrap()
        .address()
        .key_commitment();
    let recipient_seed = monario_wallet::Seed::from_bytes(&[0x44; 32]).unwrap();
    let recipient = recipient_seed
        .pq_testnet_key(
            Network::Test,
            profile,
            0,
            monario_wallet::Scope::External,
            0,
        )
        .unwrap()
        .address()
        .key_commitment();
    let mut mined = false;
    let mut mined_payment = false;
    let mut submitted_payment = false;
    driver
        .run_with(&mut node, &identity, &stop, move |node, clock| {
            let height = node
                .source()
                .chain()
                .map_err(|_| crate::Error::Storage)?
                .height();
            if role == "left" {
                if stop_path.is_file() {
                    stop_on_file.store(true, Ordering::Release);
                }
                if height == 0 && !mined {
                    let work = node
                        .prepare_work_with_coinbase(clock.unix_seconds, clock, 0, |plan| {
                            monario_pq_consensus::transaction_auth::encode_coinbase(
                                plan.height,
                                plan.miner_maximum.atoms(),
                                payout,
                            )
                            .map_err(|_| monario_chain::Error::Coinbase)
                        })
                        .map_err(|_| crate::Error::Mining)?
                        .work;
                    let verifier = monario_randomx::Verifier::new(&work.seed())
                        .map_err(|_| crate::Error::Mining)?;
                    let mut miner = cpu::Miner::with_verifier(&work, 0, 4096, verifier)
                        .map_err(|_| crate::Error::Mining)?;
                    let nonce = match miner
                        .search_batch(4096, &mining_stop)
                        .map_err(|_| crate::Error::Mining)?
                    {
                        cpu::Batch::Found(solution) => solution.nonce,
                        _ => {
                            eprintln!("{role} worker failed to mine the payment block");
                            return Err(crate::Error::Mining);
                        }
                    };
                    node.submit_work(&work, nonce, clock)
                        .map_err(|_| crate::Error::Mining)?;
                    mined = true;
                }
                if ((height == 1 && !mined_payment) || (bridge_mode && (2..6).contains(&height)))
                    && !node.mempool().is_empty()
                {
                    let work = node
                        .prepare_work_with_coinbase(clock.unix_seconds, clock, 0, |plan| {
                            monario_pq_consensus::transaction_auth::encode_coinbase(
                                plan.height,
                                plan.miner_maximum.atoms(),
                                payout,
                            )
                            .map_err(|_| monario_chain::Error::Coinbase)
                        })
                        .map_err(|_| crate::Error::Mining)?
                        .work;
                    let verifier = monario_randomx::Verifier::new(&work.seed())
                        .map_err(|_| crate::Error::Mining)?;
                    let mut miner = cpu::Miner::with_verifier(&work, 0, 4096, verifier)
                        .map_err(|_| crate::Error::Mining)?;
                    let nonce = match miner
                        .search_batch(4096, &mining_stop)
                        .map_err(|_| crate::Error::Mining)?
                    {
                        cpu::Batch::Found(solution) => solution.nonce,
                        _ => return Err(crate::Error::Mining),
                    };
                    node.submit_work(&work, nonce, clock)
                        .map_err(|_| crate::Error::Mining)?;
                    if bridge_mode { eprintln!("Mined block {}", height + 1); }
                    mined_payment = true;
                }
            } else if height >= 1 && !submitted_payment && (!bridge_mode || height <= 2) && last_spend != height {
                use monario_chain::transactions::{TransactionContext, TransactionVerifier};
                let chain = node.source().chain().map_err(|_| crate::Error::Storage)?;
                let block = node
                    .source()
                    .stored_block(chain.tip())
                    .map_err(|_| crate::Error::Storage)?;
                let coinbase = block.transactions.first().ok_or(crate::Error::Mining)?;
                let verified = chain
                    .verifier()
                    .verify(
                        coinbase,
                        TransactionContext {
                            height,
                            median_time_past: chain.median_time_past(),
                            state: chain.ledger(),
                        },
                    )
                    .map_err(|_| crate::Error::Mining)?;
                let previous_value = verified
                    .outputs
                    .first()
                    .ok_or(crate::Error::Mining)?
                    .value
                    .atoms();
                let key = seed
                    .pq_testnet_key(
                        Network::Test,
                        profile,
                        0,
                        monario_wallet::Scope::External,
                        0,
                    )
                    .map_err(|_| crate::Error::Mining)?;
                let transaction = if bridge_mode {
                    let owner = height as u32 - 1;
                    let change = seed
                        .pq_testnet_key(
                            Network::Test,
                            profile,
                            0,
                            monario_wallet::Scope::Internal,
                            owner,
                        )
                        .unwrap();
                    let funding = monario_wallet::pq_shielded::DepositFunding {
                        key: &key,
                        change: &change,
                        transaction: verified.id,
                        index: 0,
                        value: previous_value,
                        fee: 10,
                        expiry: 10,
                    };
                    let deposit = bridge::deposit(node.source(), profile, owner, funding);
                    let offset =
                        2393 + u32::from_be_bytes(deposit[2389..2393].try_into().unwrap()) as usize;
                    assert!(
                        node.submit_transaction(deposit[offset..].to_vec(), clock)
                            .is_err()
                    );
                    let mut altered = deposit.clone();
                    altered[38] ^= 1;
                    assert!(node.submit_transaction(altered, clock).is_err());
                    deposit
                } else {
                    let (destination, amount) = (recipient, 100);
                    let effects = monario_pq_consensus::transaction_auth::TransactionEffects::new(
                        vec![
                            monario_pq_consensus::transaction_auth::Output {
                                key_commitment: destination,
                                value_atoms: amount,
                            },
                            monario_pq_consensus::transaction_auth::Output {
                                key_commitment: payout,
                                value_atoms: previous_value
                                    .checked_sub(amount + 10)
                                    .ok_or(crate::Error::Mining)?,
                            },
                        ],
                        10,
                        10,
                    )
                    .map_err(|_| crate::Error::Mining)?;
                    let authorization =
                        monario_pq_consensus::transaction_auth::Authorization::sign(
                            key.signing_key(),
                            profile,
                            verified.id,
                            0,
                            &effects,
                        )
                        .map_err(|_| crate::Error::Mining)?;
                    monario_pq_consensus::transaction_auth::SpendTransaction::new(
                        vec![monario_pq_consensus::transaction_auth::SpendInput {
                            previous_transaction: verified.id,
                            previous_index: 0,
                            authorization,
                        }],
                        effects,
                    )
                    .and_then(|transaction| transaction.encode())
                    .map_err(|_| crate::Error::Mining)?
                };
                node.submit_transaction(transaction, clock)
                    .map_err(|error| {
                        eprintln!("{role} worker rejected its test payment: {error:?}");
                        crate::Error::Mining
                    })?;
                submitted_payment = !bridge_mode || height == 2;
                last_spend = height;
            }
            if role == "right" && bridge_mode && (3..6).contains(&height) && last_spend != height {
                let spend = bridge::spend(node.source(), profile, recipient, height);
                let mut altered = spend.clone();
                altered[if height != 5 { 36 + 7 } else { 36 + 8 }] ^= 1;
                assert!(node.submit_transaction(altered, clock).is_err());
                if height == 5 {
                    // Both the original and modified amounts fit the available pool.
                    // Only the original debit and payout are bound to this proof.
                    let mut repeated = spend.clone();
                    repeated.copy_within(93..125, 125);
                    assert!(node.submit_transaction(repeated, clock).is_err());
                    let mut wrong_amount = spend.clone();
                    wrong_amount[43] ^= 1;
                    assert!(node.submit_transaction(wrong_amount, clock).is_err());
                }
                assert!(monario_pq_consensus::transaction_auth::TestnetVerifier::new(profile)
                    .unwrap().transaction_length(&spend).is_err());
                node.submit_transaction(spend.clone(), clock).expect("valid pool spend");
                assert!(node.submit_transaction(spend, clock).is_err());
                eprintln!("Submitted pool spend after block {height}");
                last_spend = height;
            }
            if role == "right" && height >= if bridge_mode { 6 } else { 2 } {
                let chain = node.source().chain().map_err(|_| crate::Error::Storage)?;
                let block = node
                    .source()
                    .stored_block(chain.tip())
                    .map_err(|_| crate::Error::Storage)?;
                let received_payment = if bridge_mode {
                    bridge::check_withdrawal(chain.ledger(), &block.transactions[1], profile);
                    bridge::check_recovery(node.source(), profile, 40);
                    true
                } else {
                    block.transactions.iter().any(|raw| {
                        if !raw.starts_with(b"MPST") {
                            return false;
                        }
                        let Ok(transaction) =
                            monario_pq_consensus::transaction_auth::SpendTransaction::decode(raw)
                        else {
                            return false;
                        };
                        let Ok(transaction_id) = transaction.id() else {
                            return false;
                        };
                        chain
                            .ledger()
                            .coin(&monario_chain::ledger::OutPoint {
                                transaction: transaction_id,
                                index: 0,
                            })
                            .is_some_and(|coin| {
                                coin.script == [b"MPQO".as_slice(), &recipient].concat()
                                    && coin.value.atoms() == 100
                            })
                    })
                };
                fs::write(
                    &result_path,
                    serde_json::to_vec(&serde_json::json!({
                        "height": height,
                        "tip": chain.tip(),
                        "received_payment": received_payment,
                    }))
                    .map_err(|_| crate::Error::Storage)?,
                )
                .map_err(|_| crate::Error::Storage)?;
                if bridge_mode {
                    // Simulate an abrupt exit with SQLite open after the withdrawal commit.
                    std::process::exit(73);
                }
                stop_on_file.store(true, Ordering::Release);
            }
            Ok(())
        })
        .unwrap();
}

#[cfg(feature = "pq-testnet")]
#[test]
fn pq_testnet_two_node_processes_relay_a_payment_over_pinned_transport() {
    run_payment_nodes(false);
}

#[cfg(feature = "pq-testnet")]
#[test]
#[ignore = "requires the isolated spend-membership executable"]
fn pq_shielded_two_nodes_persist_deposit_private_spend_and_withdrawal() {
    run_payment_nodes(true);
}

#[cfg(feature = "pq-testnet")]
fn run_payment_nodes(bridge_mode: bool) {
    use std::{
        fs,
        net::{SocketAddr, TcpListener},
        process::{Child, Command, Stdio},
        thread,
        time::{Duration, Instant},
    };

    const WORKER: &str = "mining::tests::pq_testnet_node_process_worker";
    fn wait(child: &mut Child, timeout: Duration) -> Option<std::process::ExitStatus> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return Some(status);
            }
            if Instant::now() >= deadline {
                return None;
            }
            thread::sleep(Duration::from_millis(25));
        }
    }

    let _guard = REAL.lock().unwrap();
    let left_dir = crate::tests::private_tempdir();
    let right_dir = crate::tests::private_tempdir();
    let mut config = crate::tests::config();
    config.initial_bits = 0x207f_ffff;
    config.pow_limit_bits = 0x207f_ffff;
    config.coinbase_maturity = 1;
    if bridge_mode {
        config.limits.block_bytes = 950_000;
        config.limits.transaction_bytes = 900_000;
        config.limits.script_bytes = 1200;
    }
    let verifier = bridge::Verifier::new([9; 32], bridge_mode);
    let initialized = DurableChain::open(
        &left_dir.path().join("chain.sqlite"),
        config.clone(),
        root(),
        verifier,
        1_000_000,
    )
    .unwrap();
    let profile = initialized.chain().unwrap().validation_profile();
    drop(initialized);
    let profile_path = left_dir.path().join("profile.bin");
    fs::write(&profile_path, profile).unwrap();
    let pins_path = left_dir.path().join("peer-pins.bin");
    let stop_path = left_dir.path().join("stop.node");
    let result_path = right_dir.path().join("result.json");
    let reservation = TcpListener::bind("127.0.0.1:0").unwrap();
    let address: SocketAddr = reservation.local_addr().unwrap();
    drop(reservation);
    let exe = std::env::current_exe().unwrap();
    let worker = |role: &str, dir: &std::path::Path| {
        Command::new(&exe)
            .args(["--exact", WORKER, "--nocapture"])
            .env("MONAR_PQ_NODE_PROCESS_ROLE", role)
            .env("MONAR_PQ_BRIDGE_TEST", if bridge_mode { "yes" } else { "no" })
            .env("MONAR_PQ_NODE_PROCESS_DIR", dir)
            .env("MONAR_PQ_NODE_PROCESS_PROFILE", &profile_path)
            .env("MONAR_PQ_NODE_PROCESS_ADDRESS", address.to_string())
            .env("MONAR_PQ_NODE_PROCESS_PINS", &pins_path)
            .env("MONAR_PQ_NODE_PROCESS_STOP", &stop_path)
            .env("MONAR_PQ_NODE_PROCESS_RESULT", &result_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(if bridge_mode { Stdio::inherit() } else { Stdio::piped() })
            .spawn()
            .unwrap()
    };
    let mut left = worker("left", left_dir.path());
    let pin_deadline = Instant::now() + Duration::from_secs(20);
    while !pins_path.is_file() || fs::metadata(&pins_path).unwrap().len() != 64 {
        if left.try_wait().unwrap().is_some() || Instant::now() >= pin_deadline {
            let _ = left.kill();
            panic!("PQ node process did not publish its public peer pins");
        }
        thread::sleep(Duration::from_millis(25));
    }
    let mut right = worker("right", right_dir.path());
    let right_status = wait(&mut right, Duration::from_secs(if bridge_mode { 360 } else { 180 }));
    if right_status.is_none_or(|status| status.code() != Some(if bridge_mode { 73 } else { 0 })) {
        let _ = right.kill();
        let right_output = right.wait_with_output().ok();
        let _ = left.kill();
        panic!(
            "independent PQ node process failed to sync the mined block: status={right_status:?}, stdout={}, stderr={}",
            right_output
                .as_ref()
                .and_then(|output| String::from_utf8(output.stdout.clone()).ok())
                .unwrap_or_default(),
            right_output
                .and_then(|output| String::from_utf8(output.stderr).ok())
                .unwrap_or_default()
        );
    }
    fs::write(&stop_path, b"stop").unwrap();
    let left_status = wait(&mut left, Duration::from_secs(20));
    if left_status.is_none_or(|status| !status.success()) {
        let _ = left.kill();
        panic!("PQ mining node process did not stop cleanly");
    }
    let result: serde_json::Value =
        serde_json::from_slice(&fs::read(&result_path).unwrap()).unwrap();
    assert_eq!(result["height"], if bridge_mode { 6 } else { 2 });
    assert!(result["received_payment"].as_bool().unwrap_or(false));
    let profile_verifier =
        bridge::Verifier::new(profile, bridge_mode);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let right_chain = DurableChain::open(
        &right_dir.path().join("chain.sqlite"),
        config.clone(),
        root(),
        profile_verifier,
        now,
    );
    let right_chain = right_chain.expect("synced node chain did not reopen");
    assert_eq!(right_chain.chain().unwrap().height(), if bridge_mode { 6 } else { 2 });
    if bridge_mode {
        let left_chain = DurableChain::open(
            &left_dir.path().join("chain.sqlite"), config.clone(), root(),
            bridge::Verifier::new(profile, true), now,
        ).unwrap();
        for store in [&left_chain, &right_chain] {
            let chain = store.chain().unwrap();
            assert_eq!(serde_json::json!(chain.tip()), result["tip"]);
            let block = store.stored_block(chain.tip()).unwrap();
            bridge::check_withdrawal(chain.ledger(), &block.transactions[1], profile);
            bridge::check_recovery(store, profile, 40);
        }
        use monario_wallet::{
            Network, Seed,
            storage::{Password, WalletDirectory, WalletStore},
        };
        let cache_dir = crate::tests::private_tempdir();
        let wallet = WalletStore::create(
            &WalletDirectory::open(cache_dir.path()).unwrap(),
            "cache",
            Seed::from_bytes(&[0x61; 32]).unwrap(),
            Network::Test,
            &Password::from_bytes(b"disposable cache test password").unwrap(),
        )
        .unwrap();
        bridge::check_wallet_scan(&right_chain, profile, 41, &wallet);
        bridge::check_reorg(left_chain, now, profile);
        let reopened = DurableChain::open(
            &left_dir.path().join("chain.sqlite"), config, root(),
            bridge::Verifier::new(profile, true), now,
        ).unwrap();
        assert_eq!(reopened.chain().unwrap().height(), 7);
        bridge::check_recovery(&reopened, profile, 82);
        bridge::check_wallet_scan(&reopened, profile, 0, &wallet);
    }
}

#[test]
fn fixed_nonce_insufficient_work_does_not_change_chain_or_mempool() {
    let _guard = REAL.lock().unwrap();
    let (dir, n) = node();
    let limits = n.limits;
    drop(n);
    let mut cfg = crate::tests::config();
    cfg.initial_bits = 0x1d00ffff;
    cfg.pow_limit_bits = 0x1d00ffff;
    let source = DurableChain::open(
        &dir.path().join("hard.sqlite"),
        cfg,
        root(),
        V6Verifier,
        1_000_000,
    )
    .unwrap();
    let mut n = Node::new(
        source,
        limits,
        mempool::Limits {
            transactions: 100,
            bytes: 1_000_000,
            inputs: 1000,
            minimum_fee: monario_monetary::Amount::ZERO,
        },
    )
    .unwrap();
    let work = prepare(&mut n, 1105).work;
    assert!(matches!(
        n.submit_work(&work, [0; 32], clock(0)),
        Err(Error::Node(crate::Error::Protocol))
    ));
    assert_eq!(n.source().chain().unwrap().tip(), root().id);
    assert!(n.mempool().is_empty());
    assert_eq!(n.peer_count(), 0);
}
#[test]
fn real_private_payments_are_selected_reverified_and_committed_without_pow_search() {
    let _guard = REAL.lock().unwrap();
    let (_dir, mut n) = node();
    let key = monario_wallet::Seed::from_bytes(&[7; 32])
        .unwrap()
        .transparent_key(Network::Main, 0, monario_wallet::Scope::External, 0)
        .unwrap();
    let c = n.source().chain().unwrap();
    let template = c
        .build_template(root().id, 1105, 1_000_000, vec![], |plan| {
            Ok(crate::tests::coinbase_with_script(
                plan,
                100,
                key.address().script_pubkey().unwrap(),
            ))
        })
        .unwrap();
    let bytes = wire::encode(&template.block, c.limits(), &V6Verifier).unwrap();
    let first = n.import_block(&bytes, clock(0)).unwrap().id;
    append(&mut n, first, vec![], 0);
    let copy_dir = crate::tests::private_tempdir();
    let mut copy = DurableChain::open(
        &copy_dir.path().join("copy.sqlite"),
        crate::tests::config(),
        root(),
        V6Verifier,
        1_000_000,
    )
    .unwrap();
    let mut cursor = root().id;
    for (height, raw) in [
        (
            3,
            include_bytes!("../../../v6/tests/fixtures/spend-deposit-v6.bin").as_slice(),
        ),
        (
            4,
            include_bytes!("../../../v6/tests/fixtures/spend-transfer-v6.bin").as_slice(),
        ),
        (
            5,
            include_bytes!("../../../v6/tests/fixtures/spend-withdrawal-v6.bin").as_slice(),
        ),
    ] {
        n.submit_transaction(raw.to_vec(), clock(0)).unwrap();
        let cached = n
            .pool
            .known_transaction(n.source().chain().unwrap(), raw)
            .unwrap()
            .unwrap();
        let mut altered = raw.to_vec();
        let last = altered.len() - 1;
        altered[last] ^= 1;
        assert_eq!(
            n.pool
                .known_transaction(n.source().chain().unwrap(), &altered)
                .unwrap(),
            None
        );
        assert_eq!(cached, monario_v6::transaction_references(raw).unwrap().0);

        let prepared = prepare(&mut n, 1000 + 105 * height);
        assert_eq!(prepared.selection.transactions, vec![raw]);
        assert_eq!(prepared.selection.fees.atoms(), 10);
        let mut bad = prepared.work.encode().to_vec();
        let pos = bad.windows(raw.len()).position(|w| w == raw).unwrap();
        bad[pos + raw.len() - 1] ^= 1;
        assert!(Work::decode(n.source(), &bad, 2000).is_err());
        assert_eq!(n.mempool().len(), 1);
        let work = Work::decode(n.source(), prepared.work.encode(), 2000).unwrap();
        assert!(matches!(
            n.submit_work(&work, [0; 32], clock(0)),
            Ok(Submitted::Accepted(_))
        ));
        assert!(n.mempool().is_empty());
        // Offline copies must independently validate real signatures and private
        // proofs, not inherit the producer's mining-work or mempool receipts.
        let mut page = Vec::new();
        cursor = monario_chain::transfer::export(n.source(), cursor, &mut page)
            .unwrap()
            .end;
        let imported =
            monario_chain::transfer::import(&mut copy, &mut page.as_slice(), 2000).unwrap();
        assert_eq!(imported.known, 0);
        assert_eq!(imported.accepted, if height == 3 { 3 } else { 1 });
        let original = n.source().chain().unwrap();
        let copied = copy.chain().unwrap();
        assert_eq!(copied.tip(), original.tip());
        let retrieved = crate::lookup::confirmed(n.source(), cached)
            .unwrap()
            .unwrap();
        assert_eq!(retrieved.bytes, raw);
        assert_eq!(retrieved.validated_tip, original.tip());
        let retrieved_copy = crate::lookup::confirmed(&copy, cached).unwrap().unwrap();
        assert_eq!(retrieved_copy.bytes, raw);
        assert_eq!(retrieved_copy.confirmation, retrieved.confirmation);
        let audit = monario_chain::audit::page(&copy, crate::tests::root().id).unwrap();
        assert!(audit.at_tip);
        assert_eq!(audit.end, copied.tip());
        assert_eq!(u64::from(audit.blocks), copied.height());
        assert_eq!(copied.ledger().supply(), original.ledger().supply());
        assert_eq!(
            copied.ledger().shielded().root(),
            original.ledger().shielded().root()
        );
        assert_eq!(
            copied.ledger().shielded().balance,
            original.ledger().shielded().balance
        );
    }
    assert_eq!(
        n.source()
            .chain()
            .unwrap()
            .ledger()
            .shielded()
            .balance
            .atoms(),
        0
    );
}
#[test]
fn offline_work_is_canonical_read_only_and_validates_fixed_nonce_submission() {
    let _guard = REAL.lock().unwrap();
    let (_dir, mut n) = node();
    let before = n.source().chain().unwrap().tip();
    let prepared = prepare(&mut n, 1105);
    assert_eq!(prepared.work.parent(), before);
    assert_eq!(n.source().chain().unwrap().tip(), before);
    assert_eq!(n.peer_count(), 0);
    assert!(prepared.selection.transactions.is_empty());
    let work = Work::decode(n.source(), prepared.work.encode(), 2000).unwrap();
    assert_eq!(work.id(), prepared.work.id());
    assert_eq!(work.pow_preimage(), prepared.work.pow_preimage());
    assert_eq!(
        &work.pow_preimage()[work.pow_preimage().len() - 32..],
        &[0; 32]
    );
    assert_eq!(
        work.target_le(),
        monario_pow::Target::from_compact(crate::tests::config().initial_bits)
            .unwrap()
            .to_le_bytes()
    );
    assert!(matches!(
        n.submit_work(&work, [0; 32], clock(0)),
        Ok(Submitted::Accepted(_))
    ));
    assert!(matches!(
        n.submit_work(&work, [0; 32], clock(0)),
        Ok(Submitted::AlreadyKnown(_))
    ));
    n.shutdown().unwrap();
    assert!(matches!(
        n.submit_work(&work, [0; 32], clock(0)),
        Err(Error::Node(crate::Error::Stopped))
    ));
}
#[test]
fn work_decode_rejects_changed_context_bytes_counts_and_authorizations() {
    let _guard = REAL.lock().unwrap();
    let (_dir, mut n) = node();
    let prepared = prepare(&mut n, 1105);
    let packet = prepared.work.encode();
    for offset in [0, 8, 40, 72, 76, 108, 140, 176, 180, packet.len() - 1] {
        let mut bad = packet.to_vec();
        bad[offset] ^= 255;
        assert!(
            Work::decode(n.source(), &bad, 2000).is_err(),
            "offset {offset}"
        );
    }
    for len in [0, 7, 71, 72, packet.len() - 1] {
        assert!(Work::decode(n.source(), &packet[..len], 2000).is_err());
    }
    let mut trailing = packet.to_vec();
    trailing.push(0);
    assert!(Work::decode(n.source(), &trailing, 2000).is_err());
    // A different valid timestamp describes a distinct valid job, not corruption.
    let mut retimed = packet.to_vec();
    retimed[172..180].copy_from_slice(&1106u64.to_le_bytes());
    let different = Work::decode(n.source(), &retimed, 2000).unwrap();
    assert_ne!(different.id(), prepared.work.id());
    retimed[172..180].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(Work::decode(n.source(), &retimed, 2000).is_err());
    assert!(Work::decode(n.source(), &vec![0; 100_073], 2000).is_err());
    let bad = Address::new(
        Network::Main,
        Receiver::Transparent(TransparentReceiver::PublicKeyHash([7; 20])),
    )
    .encode();
    assert!(matches!(
        n.prepare_work(
            Request {
                address: &bad,
                network: Network::Regtest,
                timestamp: 1105,
                extra_data: b""
            },
            clock(0)
        ),
        Err(Error::Address)
    ));
    assert!(
        n.prepare_work(
            Request {
                address: &address(),
                network: Network::Regtest,
                timestamp: 1000,
                extra_data: b""
            },
            clock(0)
        )
        .is_err()
    );
    assert!(
        n.prepare_work(
            Request {
                address: &address(),
                network: Network::Regtest,
                timestamp: 1105,
                extra_data: &[0; 99]
            },
            clock(0)
        )
        .is_err()
    );
    assert_eq!(n.source().chain().unwrap().tip(), root().id);
    assert_eq!(n.peer_count(), 0);
}
#[test]
fn work_selection_dependencies_tip_changes_reorg_and_restart() {
    let _guard = REAL.lock().unwrap();
    let (dir, mut n) = node();
    let first = append(&mut n, root().id, vec![], 0);
    let second = append(&mut n, first, vec![], 0);
    let funding = n.source().stored_block(first).unwrap();
    let tx = zcash_primitives::transaction::Transaction::read(
        funding.transactions[0].as_slice(),
        zcash_protocol::consensus::BranchId::Nu6_3,
    )
    .unwrap();
    let parent = raw(0, Some((*tx.txid().as_ref(), 0)), 90);
    let parent_tx = zcash_primitives::transaction::Transaction::read(
        parent.as_slice(),
        zcash_protocol::consensus::BranchId::Nu6_3,
    )
    .unwrap();
    let child = raw(0, Some((*parent_tx.txid().as_ref(), 0)), 70);
    n.submit_transaction(parent.clone(), clock(0)).unwrap();
    n.submit_transaction(child.clone(), clock(0)).unwrap();
    let prepared = prepare(&mut n, 1315);
    assert_eq!(prepared.selection.transactions, vec![parent, child]);
    assert_eq!(prepared.selection.fees.atoms(), 30);
    let old_packet = prepared.work.encode().to_vec();
    let accepted = match n.submit_work(&prepared.work, [0; 32], clock(0)).unwrap() {
        Submitted::Accepted(a) => a,
        _ => panic!("new block"),
    };
    assert!(accepted.became_best);
    assert!(n.mempool().is_empty());
    assert!(
        matches!(n.submit_work(&prepared.work,[0;32],clock(0)),Ok(Submitted::AlreadyKnown(id)) if id==accepted.id)
    );
    let stale = prepare(&mut n, 1420);
    let side = append(&mut n, second, vec![], 0);
    append(&mut n, side, vec![], 0);
    assert!(matches!(
        n.submit_work(&stale.work, [0; 32], clock(0)),
        Err(Error::Stale)
    ));
    assert_eq!(n.mempool().len(), 2);
    assert_eq!(prepare(&mut n, 1525).selection.transactions.len(), 2);
    drop(n);
    let mut n = open(&dir.path().join("node.sqlite"));
    let known = Work::decode(n.source(), &old_packet, 2000).unwrap();
    assert!(matches!(
        n.submit_work(&known, [0; 32], clock(0)),
        Ok(Submitted::AlreadyKnown(_))
    ));
    assert!(n.mempool().is_empty()); // Ephemeral: transactions require replay/resubmission.
    assert!(prepare(&mut n, 1525).selection.transactions.is_empty());
}

#[test]
fn mining_crash_worker() {
    let Some(dir) = std::env::var_os("MONAR_MINING_TEST_DIR") else {
        return;
    };
    let dir = std::path::Path::new(&dir);
    let phase = std::env::var("MONAR_MINING_TEST_PHASE").unwrap();
    let mut n = open(&dir.join("node.sqlite"));
    let work = prepare(&mut n, 1105).work;
    let bytes = work.encode();
    std::fs::write(
        dir.join("work.bin"),
        if phase == "partial" {
            &bytes[..bytes.len() / 2]
        } else {
            bytes
        },
    )
    .unwrap();
    if phase == "partial" {
        std::process::exit(81);
    }
    if phase == "prepared" {
        std::process::exit(82);
    }
    n.submit_work(&work, [0; 32], clock(0)).unwrap();
    std::process::exit(83);
}
#[test]
fn process_death_preserves_old_or_committed_chain_and_retry_has_no_double_reward() {
    let _guard = REAL.lock().unwrap();
    for (phase, code) in [("partial", 81), ("prepared", 82), ("committed", 83)] {
        let (dir, n) = node();
        drop(n);
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "mining::tests::mining_crash_worker"])
            .env("MONAR_MINING_TEST_DIR", dir.path())
            .env("MONAR_MINING_TEST_PHASE", phase)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(code));
        let mut n = open(&dir.path().join("node.sqlite"));
        assert_eq!(
            n.source().chain().unwrap().height(),
            u64::from(phase == "committed")
        );
        let bytes = std::fs::read(dir.path().join("work.bin")).unwrap();
        if phase == "partial" {
            assert!(Work::decode(n.source(), &bytes, 2000).is_err());
            continue;
        }
        let work = Work::decode(n.source(), &bytes, 2000).unwrap();
        let supply = n.source().chain().unwrap().ledger().supply();
        let result = n.submit_work(&work, [0; 32], clock(0)).unwrap();
        if phase == "committed" {
            assert!(matches!(result, Submitted::AlreadyKnown(_)));
            assert_eq!(n.source().chain().unwrap().ledger().supply(), supply);
        } else {
            assert!(matches!(result, Submitted::Accepted(_)));
        }
        assert_eq!(n.source().chain().unwrap().height(), 1);
        assert_eq!(n.peer_count(), 0);
    }
}
