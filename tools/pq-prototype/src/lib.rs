#![forbid(unsafe_code)]

pub mod transport;
pub mod wallet_keys;

/// Testnet-only transparent-spend authorization using ML-DSA-65. Its encoding
/// is experimental and is not a mainnet transaction format or wallet scheme.
pub use monario_pq_consensus::transaction_auth;
#[cfg(test)]
mod tests {
    use super::transport::{Identity, PeerPolicy, accept, client_config, connect, server_config};
    use ml_dsa::{
        ExpandedSigningKey, Generate, Keypair, MlDsa44, MlDsa65, MlDsa87, MlDsaParams,
        SignatureEncoding, Verifier, signature::RandomizedSigner,
    };
    use ml_kem::{
        MlKem768,
        kem::{Decapsulate, Encapsulate, Kem},
    };
    use rustls::{
        RootCertStore,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    };
    use std::{net::TcpListener, sync::Arc, thread};

    #[test]
    fn transaction_spend_authorization_binds_canonical_effects_and_profile() {
        use super::transaction_auth::{Authorization, Error, Output, TransactionEffects};

        let signing = ml_dsa::SigningKey::<MlDsa65>::generate();
        let expanded = ExpandedSigningKey::<MlDsa65>::from_seed(signing.as_seed());
        let profile = [0x42; 32];
        let previous_transaction = [0x51; 32];
        let key_commitment =
            Authorization::key_commitment(expanded.verifying_key().encode().as_slice()).unwrap();
        let effects = TransactionEffects::new(
            vec![Output {
                key_commitment: [0x61; 32],
                value_atoms: 12_345,
            }],
            100,
            2_000,
        )
        .unwrap();
        let encoded_effects = effects.encode().unwrap();
        assert_eq!(
            TransactionEffects::decode(&encoded_effects).unwrap(),
            effects
        );
        assert_eq!(
            effects.digest().unwrap(),
            TransactionEffects::decode(&encoded_effects)
                .unwrap()
                .digest()
                .unwrap()
        );

        let authorization =
            Authorization::sign(&expanded, profile, previous_transaction, 7, &effects).unwrap();
        authorization
            .verify(profile, key_commitment, previous_transaction, 7, &effects)
            .unwrap();

        let encoded = authorization.encode().unwrap();
        assert_eq!(encoded.len(), 5_370);
        assert_eq!(Authorization::decode(&encoded).unwrap(), authorization);
        Authorization::decode(&encoded)
            .unwrap()
            .verify(profile, key_commitment, previous_transaction, 7, &effects)
            .unwrap();

        let changed_outputs = TransactionEffects::new(
            vec![Output {
                key_commitment: [0x61; 32],
                value_atoms: 12_346,
            }],
            100,
            2_000,
        )
        .unwrap();
        let changed_fee = TransactionEffects::new(
            vec![Output {
                key_commitment: [0x61; 32],
                value_atoms: 12_345,
            }],
            101,
            2_000,
        )
        .unwrap();
        let changed_expiry = TransactionEffects::new(
            vec![Output {
                key_commitment: [0x61; 32],
                value_atoms: 12_345,
            }],
            100,
            2_001,
        )
        .unwrap();
        for changed in [&changed_outputs, &changed_fee, &changed_expiry] {
            assert_eq!(
                authorization.verify(profile, key_commitment, previous_transaction, 7, changed),
                Err(Error::Encoding)
            );
        }
        assert_eq!(
            authorization.verify(
                [0x43; 32],
                key_commitment,
                previous_transaction,
                7,
                &effects
            ),
            Err(Error::Encoding)
        );
        assert_eq!(
            authorization.verify(profile, key_commitment, previous_transaction, 8, &effects),
            Err(Error::Encoding)
        );
        assert_eq!(
            authorization.verify(profile, [0x99; 32], previous_transaction, 7, &effects),
            Err(Error::Encoding)
        );

        let mut trailing = encoded_effects.clone();
        trailing.push(0);
        assert_eq!(TransactionEffects::decode(&trailing), Err(Error::Encoding));
        let mut bad_count = encoded_effects.clone();
        bad_count[5..7].copy_from_slice(&0_u16.to_le_bytes());
        assert_eq!(TransactionEffects::decode(&bad_count), Err(Error::Encoding));
        let mut wrong_effects_version = encoded_effects;
        wrong_effects_version[4] = 2;
        assert_eq!(
            TransactionEffects::decode(&wrong_effects_version),
            Err(Error::Encoding)
        );

        let mut trailing_auth = encoded.clone();
        trailing_auth.push(0);
        assert_eq!(Authorization::decode(&trailing_auth), Err(Error::Encoding));
        let mut wrong_auth_version = encoded;
        wrong_auth_version[4] = 2;
        assert_eq!(
            Authorization::decode(&wrong_auth_version),
            Err(Error::Encoding)
        );
        assert!(TransactionEffects::new(Vec::new(), 0, 1).is_err());
        assert!(
            TransactionEffects::new(
                (0..=TransactionEffects::MAX_OUTPUTS)
                    .map(|index| Output {
                        key_commitment: [u8::try_from(index % 255 + 1).unwrap(); 32],
                        value_atoms: 1,
                    })
                    .collect(),
                0,
                1,
            )
            .is_err()
        );
        assert!(
            TransactionEffects::new(
                vec![Output {
                    key_commitment: [0; 32],
                    value_atoms: 1
                }],
                0,
                1
            )
            .is_err()
        );
        assert!(
            TransactionEffects::new(
                vec![
                    Output {
                        key_commitment: [1; 32],
                        value_atoms: u64::MAX
                    },
                    Output {
                        key_commitment: [2; 32],
                        value_atoms: 1
                    }
                ],
                0,
                1
            )
            .is_err()
        );
        assert!(
            TransactionEffects::new(
                vec![Output {
                    key_commitment: [1; 32],
                    value_atoms: 1
                }],
                0,
                0
            )
            .is_err()
        );
        assert!(
            Authorization::sign(&expanded, [0; 32], previous_transaction, 7, &effects).is_err()
        );
        assert!(Authorization::sign(&expanded, profile, [0; 32], 7, &effects).is_err());
    }

    #[test]
    fn pq_transaction_validates_chain_utxos_and_conserves_value() {
        use super::transaction_auth::{
            Authorization, Error, LockedOutput, Output, SpendInput, SpendTransaction,
            TransactionEffects,
        };

        let signing = ml_dsa::SigningKey::<MlDsa65>::generate();
        let expanded = ExpandedSigningKey::<MlDsa65>::from_seed(signing.as_seed());
        let profile = [0x21; 32];
        let previous_transaction = [0x31; 32];
        let key_commitment =
            Authorization::key_commitment(expanded.verifying_key().encode().as_slice()).unwrap();
        let effects = TransactionEffects::new(
            vec![Output {
                key_commitment: [0x41; 32],
                value_atoms: 900,
            }],
            100,
            50,
        )
        .unwrap();
        let authorization =
            Authorization::sign(&expanded, profile, previous_transaction, 0, &effects).unwrap();
        let input = SpendInput {
            previous_transaction,
            previous_index: 0,
            authorization,
        };
        let transaction = SpendTransaction::new(vec![input.clone()], effects.clone()).unwrap();
        let lookup = |txid, index| {
            (txid == previous_transaction && index == 0).then_some(LockedOutput {
                key_commitment,
                value_atoms: 1_000,
            })
        };
        let encoded = transaction.encode().unwrap();
        let decoded = SpendTransaction::decode(&encoded).unwrap();
        assert_eq!(decoded, transaction);
        assert_eq!(decoded.id().unwrap(), transaction.id().unwrap());
        decoded.validate(profile, 49, lookup).unwrap();
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(SpendTransaction::decode(&trailing), Err(Error::Encoding));
        let mut mismatched_outpoint = encoded;
        mismatched_outpoint[11] ^= 1;
        assert_eq!(
            SpendTransaction::decode(&mismatched_outpoint),
            Err(Error::Encoding)
        );
        transaction.validate(profile, 49, lookup).unwrap();
        assert_eq!(
            transaction.validate(profile, 50, lookup),
            Err(Error::Expired)
        );
        assert_eq!(
            transaction.validate(profile, 49, |_, _| None),
            Err(Error::MissingInput)
        );

        let duplicate = SpendTransaction::new(vec![input.clone(), input], effects.clone()).unwrap();
        assert_eq!(
            duplicate.validate(profile, 49, lookup),
            Err(Error::DuplicateInput)
        );

        let overspending_effects = TransactionEffects::new(
            vec![Output {
                key_commitment: [0x41; 32],
                value_atoms: 901,
            }],
            100,
            50,
        )
        .unwrap();
        let overspending_authorization = Authorization::sign(
            &expanded,
            profile,
            previous_transaction,
            0,
            &overspending_effects,
        )
        .unwrap();
        let underfunded = SpendTransaction::new(
            vec![SpendInput {
                previous_transaction,
                previous_index: 0,
                authorization: overspending_authorization,
            }],
            overspending_effects,
        )
        .unwrap();
        assert_eq!(
            underfunded.validate(profile, 49, lookup),
            Err(Error::ValueMismatch)
        );

        assert!(SpendTransaction::new(Vec::new(), effects).is_err());
    }

    #[test]
    fn pq_spend_adapter_uses_chain_verifier_and_ledger_contract() {
        use super::transaction_auth::{
            Authorization, Output, SpendInput, SpendTransaction, TestnetVerifier,
            TransactionEffects,
        };
        use monario_chain::{
            ledger::{Coin, LedgerView, OutPoint, ShieldedTree},
            transactions::{TransactionContext, TransactionVerifier},
        };
        use monario_monetary::{Amount, Supply};

        struct State {
            outpoint: OutPoint,
            coin: Coin,
            shielded: ShieldedTree,
        }

        impl LedgerView for State {
            fn shielded(&self) -> &ShieldedTree {
                &self.shielded
            }
            fn has_nullifier(&self, _: &[u8; 32]) -> bool {
                false
            }
            fn has_anchor(&self, _: &[u8; 32]) -> bool {
                false
            }
            fn coin(&self, outpoint: &OutPoint) -> Option<&Coin> {
                (outpoint == &self.outpoint).then_some(&self.coin)
            }
            fn contains_transaction(&self, _: &[u8; 32]) -> bool {
                false
            }
            fn supply(&self) -> Supply {
                Supply::ZERO
            }
        }

        fn context(state: &State) -> TransactionContext<'_> {
            TransactionContext {
                height: 49,
                median_time_past: 0,
                state,
            }
        }

        let signing = ml_dsa::SigningKey::<MlDsa65>::generate();
        let expanded = ExpandedSigningKey::<MlDsa65>::from_seed(signing.as_seed());
        let profile = [0x72; 32];
        let previous_transaction = [0x73; 32];
        let key_commitment =
            Authorization::key_commitment(expanded.verifying_key().encode().as_slice()).unwrap();
        let outpoint = OutPoint {
            transaction: previous_transaction,
            index: 0,
        };
        let state = State {
            outpoint,
            coin: Coin {
                value: Amount::from_atoms(1_000).unwrap(),
                script: [b"MPQO".as_slice(), &key_commitment].concat(),
                created_height: 1,
                coinbase: false,
            },
            shielded: ShieldedTree::default(),
        };
        let effects = TransactionEffects::new(
            vec![Output {
                key_commitment: [0x74; 32],
                value_atoms: 900,
            }],
            100,
            50,
        )
        .unwrap();
        let input = SpendInput {
            previous_transaction,
            previous_index: 0,
            authorization: Authorization::sign(
                &expanded,
                profile,
                previous_transaction,
                0,
                &effects,
            )
            .unwrap(),
        };
        let raw = SpendTransaction::new(vec![input], effects)
            .unwrap()
            .encode()
            .unwrap();
        let verifier = TestnetVerifier::new(profile).unwrap();
        assert_eq!(verifier.transaction_length(&raw).unwrap(), raw.len());
        let mut followed_by_another_tx = raw.clone();
        followed_by_another_tx.extend_from_slice(b"next transaction");
        assert_eq!(
            verifier
                .transaction_length(&followed_by_another_tx)
                .unwrap(),
            raw.len()
        );
        let verified = verifier.verify(&raw, context(&state)).unwrap();
        assert_eq!(verified.inputs, vec![outpoint]);
        assert_eq!(verified.outputs.len(), 1);
        assert_eq!(verified.outputs[0].value.atoms(), 900);
        assert_eq!(
            verified.outputs[0].script,
            [b"MPQO".as_slice(), &[0x74; 32]].concat()
        );
        assert!(!verified.has_shielded_bundle);
        assert_eq!(verified.coinbase_height, None);

        let wrong_profile = TestnetVerifier::new([0x75; 32]).unwrap();
        assert!(wrong_profile.verify(&raw, context(&state)).is_err());
        assert!(
            verifier
                .verify(b"legacy transaction", context(&state))
                .is_err()
        );
        let non_pq_state = State {
            outpoint,
            coin: Coin {
                value: Amount::from_atoms(1_000).unwrap(),
                script: vec![0x51],
                created_height: 1,
                coinbase: false,
            },
            shielded: ShieldedTree::default(),
        };
        assert!(matches!(
            verifier.verify(&raw, context(&non_pq_state)),
            Err(monario_chain::transactions::TransactionError::Invalid)
        ));
        assert_eq!(
            verifier.transaction_length(&raw[..raw.len() - 1]),
            Err(monario_chain::transactions::TransactionError::Invalid)
        );

        let coinbase = super::transaction_auth::encode_coinbase(49, 500, [0x79; 32]).unwrap();
        assert_eq!(
            verifier.transaction_length(&coinbase).unwrap(),
            coinbase.len()
        );
        let verified_coinbase = verifier.verify(&coinbase, context(&state)).unwrap();
        assert_eq!(verified_coinbase.coinbase_height, Some(49));
        assert!(verified_coinbase.inputs.is_empty());
        assert_eq!(verified_coinbase.outputs[0].value.atoms(), 500);
        assert_eq!(
            verified_coinbase.outputs[0].script,
            [b"MPQO".as_slice(), &[0x79; 32]].concat()
        );
        assert!(
            verifier
                .verify(
                    &super::transaction_auth::encode_coinbase(48, 500, [0x79; 32]).unwrap(),
                    context(&state),
                )
                .is_err()
        );
        let mut trailing_coinbase = coinbase.clone();
        trailing_coinbase.push(0);
        assert!(
            verifier
                .verify(&trailing_coinbase, context(&state))
                .is_err()
        );
        assert!(super::transaction_auth::encode_coinbase(49, 500, [0; 32]).is_err());

        let block_transactions = [(verified.id, verified.authorization_digest)];
        assert_ne!(
            verifier
                .block_commitment_with_state(
                    [0x76; 32],
                    2,
                    &block_transactions,
                    state.shielded.root(),
                )
                .unwrap(),
            verifier
                .block_commitment_with_state([0x76; 32], 2, &block_transactions, [0x77; 32],)
                .unwrap()
        );
    }

    #[test]
    fn pq_coinbase_passes_chain_template_and_overclaim_checks() {
        use super::transaction_auth::{TestnetVerifier, encode_coinbase};
        use monario_chain::{Chain, Root, consensus};

        let profile = [0x81; 32];
        let verifier = TestnetVerifier::new(profile).unwrap();
        let config = consensus::candidate_config(
            profile,
            consensus::CANDIDATE_INITIAL_BITS,
            consensus::CANDIDATE_POW_LIMIT_BITS,
        );
        let root = Root {
            id: [0x82; 32],
            timestamp: 1_000,
            commitment: [0x83; 32],
        };
        let chain = Chain::new(config, root, verifier).unwrap();
        let template = chain
            .build_template(root.id, 1_010, 1_010, Vec::new(), |plan| {
                encode_coinbase(plan.height, plan.miner_maximum.atoms(), [0x84; 32])
                    .map_err(|_| monario_chain::Error::Coinbase)
            })
            .unwrap();
        assert_eq!(template.coinbase.height, 1);
        assert_eq!(template.block.transactions.len(), 1);
        assert_eq!(template.block.header.nonce, [0; 32]);

        assert!(matches!(
            chain.build_template(root.id, 1_010, 1_010, Vec::new(), |plan| {
                encode_coinbase(plan.height, plan.miner_maximum.atoms() + 1, [0x84; 32])
                    .map_err(|_| monario_chain::Error::Coinbase)
            }),
            Err(monario_chain::Error::OverclaimedReward)
        ));
    }

    #[test]
    fn mined_pq_coinbase_block_is_accepted_by_two_persistent_chains() {
        use super::transaction_auth::{TestnetVerifier, encode_coinbase};
        use monario_chain::{
            Chain, Root, consensus,
            ledger::OutPoint,
            storage::DurableChain,
            transactions::{TransactionContext, TransactionVerifier},
        };
        use monario_pow::Target;

        let profile = [0x91; 32];
        let config = consensus::candidate_config(profile, 0x207f_ffff, 0x207f_ffff);
        let root = Root {
            id: [0x92; 32],
            timestamp: 1_000,
            commitment: [0x93; 32],
        };
        let receiver_commitment = [0x94; 32];
        let verifier = TestnetVerifier::new(profile).unwrap();
        let pq_profile = Chain::new(config.clone(), root, TestnetVerifier::new(profile).unwrap())
            .unwrap()
            .validation_profile();
        let v6_profile = Chain::new(
            config.clone(),
            root,
            monario_chain::transactions::UnavailableV6,
        )
        .unwrap()
        .validation_profile();
        assert_ne!(pq_profile, v6_profile);
        let template = Chain::new(config.clone(), root, verifier)
            .unwrap()
            .build_template(root.id, 1_010, 1_010, Vec::new(), |plan| {
                encode_coinbase(plan.height, plan.miner_maximum.atoms(), receiver_commitment)
                    .map_err(|_| monario_chain::Error::Coinbase)
            })
            .unwrap();

        let target = Target::from_compact(template.block.header.bits).unwrap();
        let mut randomx = monario_randomx::Verifier::new(&template.pow_seed).unwrap();
        let mut mined = template.block;
        for candidate in 0_u64..4_096 {
            mined.header.nonce[..8].copy_from_slice(&candidate.to_le_bytes());
            let digest = randomx.hash(&mined.header.pow_preimage(&profile)).unwrap();
            if target.accepts(&digest) {
                break;
            }
            assert_ne!(candidate, 4_095, "easy-target prototype mining exhausted");
        }
        drop(randomx);

        let block_id = mined.header.id(&profile);
        let coinbase_id = {
            let state =
                Chain::new(config.clone(), root, TestnetVerifier::new(profile).unwrap()).unwrap();
            let verified = TestnetVerifier::new(profile)
                .unwrap()
                .verify(
                    &mined.transactions[0],
                    TransactionContext {
                        height: 1,
                        median_time_past: root.timestamp,
                        state: state.ledger(),
                    },
                )
                .unwrap();
            verified.id
        };
        let encoded = monario_chain::wire::encode(
            &mined,
            &config.limits,
            &TestnetVerifier::new(profile).unwrap(),
        )
        .unwrap();

        let first_dir = tempfile::tempdir().unwrap();
        let first_path = first_dir
            .path()
            .canonicalize()
            .unwrap()
            .join("first.sqlite");
        let mut first = DurableChain::open(
            &first_path,
            config.clone(),
            root,
            TestnetVerifier::new(profile).unwrap(),
            1_010,
        )
        .unwrap();
        first.submit_encoded(&encoded, 1_010).unwrap();
        let found = first
            .chain()
            .unwrap()
            .ledger()
            .coin(&OutPoint {
                transaction: coinbase_id,
                index: 0,
            })
            .unwrap();
        assert_eq!(
            found.script,
            [b"MPQO".as_slice(), &receiver_commitment].concat()
        );
        assert_eq!(first.chain().unwrap().tip(), block_id);
        drop(first);

        assert!(matches!(
            DurableChain::open(
                &first_path,
                config.clone(),
                root,
                monario_chain::transactions::UnavailableV6,
                1_010,
            ),
            Err(monario_chain::storage::StorageError::Identity)
        ));

        let second_dir = tempfile::tempdir().unwrap();
        let second_path = second_dir
            .path()
            .canonicalize()
            .unwrap()
            .join("second.sqlite");
        let mut second = DurableChain::open(
            &second_path,
            config,
            root,
            TestnetVerifier::new(profile).unwrap(),
            1_010,
        )
        .unwrap();
        second.submit_encoded(&encoded, 1_010).unwrap();
        assert_eq!(second.chain().unwrap().height(), 1);
        assert_eq!(second.chain().unwrap().tip(), block_id);
        let found = second
            .chain()
            .unwrap()
            .ledger()
            .coin(&OutPoint {
                transaction: coinbase_id,
                index: 0,
            })
            .unwrap();
        assert_eq!(
            found.script,
            [b"MPQO".as_slice(), &receiver_commitment].concat()
        );
    }

    fn tls_pair() -> (rustls::ClientConfig, rustls::server::ServerConfig, String) {
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(["localhost".to_string()]).unwrap();
        let certificate = params.self_signed(&key_pair).unwrap();
        let der = CertificateDer::from(certificate.der().as_ref().to_vec());
        let private = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
        let mut roots = RootCertStore::empty();
        roots.add(der.clone()).unwrap();
        let client = client_config(roots).unwrap();
        let server = server_config(vec![der], private).unwrap();
        (client, server, "localhost".to_string())
    }

    fn exchange(
        client_profile: [u8; 32],
        server_profile: [u8; 32],
        wrong_pin: bool,
        send_hello: bool,
    ) -> bool {
        let (client_tls, server_tls, name) = tls_pair();
        let client_id = Identity::generate();
        let server_id = Identity::generate();
        let pin = if wrong_pin {
            Identity::generate().public_key()
        } else {
            server_id.public_key()
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server_key = server_id.public_key();
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let result = accept(
                socket,
                server_tls,
                &server_id,
                PeerPolicy::Any,
                server_profile,
                [9; 32],
            );
            if let Ok(mut connection) = result {
                if send_hello {
                    use std::io::Read;
                    let mut hello = [0; 5];
                    connection.read_exact(&mut hello).unwrap();
                    return hello == *b"HELLO";
                }
                return true;
            }
            false
        });
        let socket = std::net::TcpStream::connect(address).unwrap();
        let expected = if wrong_pin { pin } else { server_key };
        let result = connect(
            socket,
            client_tls,
            &name,
            &client_id,
            expected,
            client_profile,
            [9; 32],
        );
        let client_ok = result.is_ok();
        if let Ok(mut connection) = result {
            if send_hello {
                use std::io::Write;
                connection.write_all(b"HELLO").unwrap();
            }
        }
        let server_result = server.join().unwrap();
        client_ok && server_result
    }

    #[test]
    fn mlkem768_round_trip_and_implicit_rejection() {
        let (decapsulation_key, encapsulation_key) = MlKem768::generate_keypair();
        let (ciphertext, sender_key) = encapsulation_key.encapsulate();
        assert_eq!(sender_key, decapsulation_key.decapsulate(&ciphertext));
        let mut changed = ciphertext;
        changed[0] ^= 1;
        assert_ne!(sender_key, decapsulation_key.decapsulate(&changed));
    }

    #[test]
    fn mldsa65_round_trip_sizes_and_rejects_mutations() {
        let key = ml_dsa::SigningKey::<MlDsa65>::generate();
        let expanded = ExpandedSigningKey::<MlDsa65>::from_seed(key.as_seed());
        let message = b"Monario isolated PQ prototype";
        let mut rng = getrandom::SysRng;
        let signature = expanded.try_sign_with_rng(&mut rng, message).unwrap();
        assert_eq!(expanded.verifying_key().encode().len(), 1_952);
        assert_eq!(signature.to_bytes().len(), 3_309);
        expanded
            .verifying_key()
            .verify(message, &signature)
            .unwrap();
        let mut changed = signature.to_bytes().as_slice().to_vec();
        changed[0] ^= 1;
        let encoded = ml_dsa::EncodedSignature::<MlDsa65>::try_from(changed.as_slice()).unwrap();
        let decoded = ml_dsa::Signature::<MlDsa65>::decode(&encoded).unwrap();
        assert!(expanded.verifying_key().verify(message, &decoded).is_err());
    }

    fn parameter_set<P: MlDsaParams>(public_len: usize, signature_len: usize) {
        let key = ml_dsa::SigningKey::<P>::generate();
        let expanded = ExpandedSigningKey::<P>::from_seed(key.as_seed());
        let message = b"FIPS 204 parameter-set smoke test";
        let mut rng = getrandom::SysRng;
        let signature = expanded.try_sign_with_rng(&mut rng, message).unwrap();
        assert_eq!(expanded.verifying_key().encode().len(), public_len);
        assert_eq!(signature.to_bytes().len(), signature_len);
        expanded
            .verifying_key()
            .verify(message, &signature)
            .unwrap();
    }

    #[test]
    fn all_fips204_parameter_sets_round_trip_with_expected_sizes() {
        parameter_set::<MlDsa44>(1_312, 2_420);
        parameter_set::<MlDsa65>(1_952, 3_309);
        parameter_set::<MlDsa87>(2_592, 4_627);
    }

    #[test]
    #[ignore = "SLH-DSA pure-Rust correctness test is run in release mode"]
    fn slh_dsa_shake_128s_fips205_round_trip_and_rejects_mutations() {
        use fips205::{
            slh_dsa_shake_128s,
            traits::{SerDes, Signer, Verifier},
        };

        let (public_key, private_key) = slh_dsa_shake_128s::try_keygen().unwrap();
        let message = b"Monario isolated FIPS 205 comparison";
        let context = b"Monario/PQ-spend-test/v1";
        let signature = private_key.try_sign(message, context, true).unwrap();
        let public_bytes = public_key.into_bytes();
        assert_eq!(public_bytes.len(), 32);
        assert_eq!(signature.len(), 7_856);

        let public_key = slh_dsa_shake_128s::PublicKey::try_from_bytes(public_bytes).unwrap();
        assert!(public_key.verify(message, &signature, context));
        assert!(!public_key.verify(b"mutated message", &signature, context));
        assert!(!public_key.verify(message, &signature, b"wrong context"));
        let mut changed_signature = signature;
        changed_signature[0] ^= 1;
        assert!(!public_key.verify(message, &changed_signature, context));
    }

    #[test]
    fn aws_lc_rcgen_mldsa_pkcs8_decodes_to_the_same_rustcrypto_identity() {
        use ml_dsa::pkcs8::PrivateKeyInfoRef;

        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
        let private = pair.serialize_der();
        let info = PrivateKeyInfoRef::try_from(private.as_slice()).unwrap();
        let signing = ml_dsa::SigningKey::<MlDsa65>::try_from(info).unwrap();
        assert_eq!(
            pair.public_key_raw(),
            signing.verifying_key().encode().as_slice()
        );
    }

    #[test]
    fn rustls_accepts_mldsa_tls_certificate_from_the_persisted_seed() {
        use ml_dsa::pkcs8::{EncodePrivateKey, PrivateKeyInfoRef};

        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
        let private = pair.serialize_der();
        let info = PrivateKeyInfoRef::try_from(private.as_slice()).unwrap();
        let signing = ml_dsa::SigningKey::<MlDsa65>::try_from(info).unwrap();
        let pkcs8 = signing.to_pkcs8_der().unwrap();
        let certificate = rcgen::CertificateParams::new(["localhost".to_string()])
            .unwrap()
            .self_signed(&pair)
            .unwrap();
        let der = CertificateDer::from(certificate.der().as_ref().to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_bytes().to_vec()));
        let _ = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key)
        .unwrap();
    }

    #[test]
    fn tls13_hybrid_handshake_authenticates_pinned_pq_identities_without_fallback() {
        assert!(exchange([2; 32], [2; 32], false, false));
    }

    #[test]
    fn implemented_transport_rejects_wrong_pins_and_profiles_before_hello() {
        assert!(!exchange([2; 32], [2; 32], true, false));
        assert!(!exchange([2; 32], [3; 32], false, false));
    }

    #[test]
    fn tls_hybrid_authenticates_over_local_tcp_and_gates_application_hello() {
        assert!(exchange([2; 32], [2; 32], false, true));
    }
}
