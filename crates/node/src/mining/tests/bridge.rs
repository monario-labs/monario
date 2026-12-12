//! Isolated node profile. One rolling UTXO commits to the shared pool.
use monario_chain::{
    LedgerView,
    ledger::OutPoint,
    transactions::{
        Output, TransactionContext, TransactionError as Error, TransactionVerifier,
        VerifiedTransaction,
    },
};
use monario_monetary::Amount;
use monario_pq_consensus::transaction_auth::TestnetVerifier;
use sha2::{Digest, Sha256, Sha384};
use std::{
    io::Write,
    process::{Command, Stdio},
};

type Hash = [u8; 32];
const RECORD: usize = 88 + 2 * 2353 + 385776;
const PATH: usize = 256 * 32;
const SPEND: usize = 36 + RECORD + PATH;
const OUTPUT: usize = 2353;
const PREFIX: usize = 36 + OUTPUT + 4;
type Store = monario_chain::storage::DurableChain<Verifier>;

fn pair(domain: &[u8; 4], a: Hash, b: Hash) -> Hash {
    Sha256::new()
        .chain_update(domain)
        .chain_update(a)
        .chain_update(b)
        .finalize()
        .into()
}

struct PoolState {
    count: u32,
    frontier: [Hash; 32],
    spent: Hash,
}

impl Default for PoolState {
    fn default() -> Self {
        let mut spent = [0; 32];
        for _ in 0..256 {
            spent = pair(b"MNS4", spent, spent);
        }
        Self {
            count: 0,
            frontier: [[0; 32]; 32],
            spent,
        }
    }
}

impl PoolState {
    fn encode(&self) -> Vec<u8> {
        [
            b"MPF4".as_slice(),
            &self.count.to_be_bytes(),
            self.frontier.as_flattened(),
            &self.spent,
        ]
        .concat()
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != 1064 || !bytes.starts_with(b"MPF4") {
            return Err(Error::Invalid);
        }
        let mut frontier = [[0; 32]; 32];
        frontier.as_flattened_mut().copy_from_slice(&bytes[8..1032]);
        Ok(Self {
            count: u32::from_be_bytes(bytes[4..8].try_into().unwrap()),
            frontier,
            spent: bytes[1032..].try_into().unwrap(),
        })
    }

    fn append(&mut self, mut leaf: Hash) -> Result<(), Error> {
        let next = self.count.checked_add(1).ok_or(Error::Invalid)?;
        for level in 0..32 {
            if self.count >> level & 1 == 0 {
                self.frontier[level] = leaf;
                break;
            }
            leaf = pair(b"MNT1", self.frontier[level], leaf);
            self.frontier[level] = [0; 32];
        }
        self.count = next;
        Ok(())
    }

    fn root(&self) -> Hash {
        let mut empty = [0; 32];
        let mut current = empty;
        for level in 0..32 {
            current = if self.count >> level & 1 == 0 {
                pair(b"MNT1", current, empty)
            } else {
                pair(b"MNT1", self.frontier[level], current)
            };
            empty = pair(b"MNT1", empty, empty);
        }
        current
    }

    // Prove the nullifier slot was empty and update that same path.
    fn mark(&mut self, nf: Hash, path: &[u8]) -> Result<(), Error> {
        if path.len() != PATH {
            return Err(Error::Invalid);
        }
        let mut old = [0; 32];
        let mut new = id(&nf);
        for (level, chunk) in path.chunks_exact(32).enumerate() {
            let sibling = chunk.try_into().unwrap();
            let up = |h| {
                if nf[level / 8] >> (level % 8) & 1 == 0 {
                    pair(b"MNS4", h, sibling)
                } else {
                    pair(b"MNS4", sibling, h)
                }
            };
            old = up(old);
            new = up(new);
        }
        if old != self.spent {
            return Err(Error::Invalid);
        }
        self.spent = new;
        Ok(())
    }
}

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

fn signed_offset(bytes: &[u8]) -> Result<usize, Error> {
    let len = u32::from_be_bytes(
        bytes
            .get(PREFIX - 4..PREFIX)
            .ok_or(Error::Invalid)?
            .try_into()
            .unwrap(),
    ) as usize;
    if !(1..=380_000).contains(&len) || bytes.len() < PREFIX + len {
        return Err(Error::Invalid);
    }
    Ok(PREFIX + len)
}

fn helper(mode: &str, bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tools/pq-shielded-prototype/target/debug")
        .join(format!("spend-membership{}", std::env::consts::EXE_SUFFIX));
    let mut child = Command::new(path)
        .arg(mode)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| Error::BackendUnavailable)?;
    let sent = child
        .stdin
        .take()
        .ok_or(Error::BackendUnavailable)?
        .write_all(bytes);
    let output = child
        .wait_with_output()
        .map_err(|_| Error::BackendUnavailable)?;
    if sent.is_err() || !output.status.success() {
        return Err(Error::Invalid);
    }
    Ok(output.stdout)
}

pub(super) fn deposit_profile(profile: Hash) -> Hash {
    id(&[b"deposit".as_slice(), &profile].concat())
}

pub(super) fn lock(opening: &[u8]) -> [u8; 48] {
    Sha384::new()
        .chain_update(b"Monario/bridge-test/deposit")
        .chain_update(opening)
        .finalize()
        .into()
}

pub(super) fn id(bytes: &[u8]) -> Hash {
    Sha256::new()
        .chain_update(b"Monario/bridge-test/id")
        .chain_update(bytes)
        .finalize()
        .into()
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

pub(super) struct Verifier {
    base: TestnetVerifier,
    profile: Hash,
    enabled: bool,
}

impl Verifier {
    pub(super) fn new(profile: Hash, enabled: bool) -> Self {
        Self {
            base: TestnetVerifier::new(profile).unwrap(),
            profile,
            enabled,
        }
    }
}

impl TransactionVerifier for Verifier {
    fn consensus_id(&self) -> Hash {
        if self.enabled {
            id(b"shared-pool-v4")
        } else {
            self.base.consensus_id()
        }
    }
    fn block_commitment(
        &self,
        parent: Hash,
        height: u64,
        tx: &[(Hash, Hash)],
    ) -> Result<Hash, Error> {
        self.base.block_commitment(parent, height, tx)
    }
    fn block_commitment_with_state(
        &self,
        parent: Hash,
        height: u64,
        tx: &[(Hash, Hash)],
        state: Hash,
    ) -> Result<Hash, Error> {
        self.base
            .block_commitment_with_state(parent, height, tx, state)
    }
    fn transaction_length(&self, bytes: &[u8]) -> Result<usize, Error> {
        if self.enabled && bytes.starts_with(b"MPD4") {
            let offset = signed_offset(bytes)?;
            let signed = &bytes[offset..];
            if !signed.starts_with(b"MPST") {
                return Err(Error::Invalid);
            }
            return Ok(offset + self.base.transaction_length(signed)?);
        }
        if self.enabled && bytes.starts_with(b"MPS4") {
            return (bytes.len() >= SPEND)
                .then_some(SPEND)
                .ok_or(Error::Invalid);
        }
        self.base.transaction_length(bytes)
    }
    fn transaction_references(&self, bytes: &[u8]) -> Result<Vec<OutPoint>, Error> {
        if bytes.len() != self.transaction_length(bytes)? {
            return Err(Error::Invalid);
        }
        if self.enabled && bytes.starts_with(b"MPD4") {
            let mut inputs = self
                .base
                .transaction_references(&bytes[signed_offset(bytes)?..])?;
            if inputs.len() != 1 {
                return Err(Error::Invalid);
            }
            if bytes[4..36] != [0; 32] {
                inputs.push(OutPoint {
                    transaction: bytes[4..36].try_into().unwrap(),
                    index: 0,
                });
            }
            return Ok(inputs);
        }
        if self.enabled && bytes.starts_with(b"MPS4") {
            return Ok(vec![OutPoint {
                transaction: bytes[4..36].try_into().map_err(|_| Error::Invalid)?,
                index: 0,
            }]);
        }
        self.base.transaction_references(bytes)
    }
    fn verify(
        &self,
        bytes: &[u8],
        context: TransactionContext<'_>,
    ) -> Result<VerifiedTransaction, Error> {
        if !self.enabled || !(bytes.starts_with(b"MPD4") || bytes.starts_with(b"MPS4")) {
            return self.base.verify(bytes, context);
        }
        let inputs = self.transaction_references(bytes)?;
        let outputs = if bytes.starts_with(b"MPD4") {
            let offset = signed_offset(bytes)?;
            let (mut state, balance) = if inputs.len() == 1 {
                // Only the unique first reward can initialize the pool.
                let first = context.state.coin(&inputs[0]).ok_or(Error::MissingInput)?;
                if !first.coinbase || first.created_height != 1 || inputs[0].index != 0 {
                    return Err(Error::Invalid);
                }
                (PoolState::default(), 0)
            } else {
                let old = context.state.coin(&inputs[1]).ok_or(Error::MissingInput)?;
                (PoolState::decode(&old.script)?, old.value.atoms())
            };
            let tx = TestnetVerifier::new(deposit_profile(self.profile))
                .map_err(|_| Error::Invalid)?
                .verify(&bytes[offset..], context)?;
            if tx.outputs.len() != 2
                || tx.outputs[0].script != [b"MPQO".as_slice(), &lock(&bytes[4..offset])].concat()
            {
                return Err(Error::Invalid);
            }
            let mut outputs = tx.outputs;
            let amount = outputs[0].value.atoms();
            let record = monario_wallet::pq_shielded::PqShieldedEncryptedOutput::decode(
                &bytes[36..36 + OUTPUT],
            )
            .map_err(|_| Error::Invalid)?;
            let request = [
                self.profile.as_slice(),
                &amount.to_be_bytes(),
                &record.commitment(),
                &bytes[PREFIX..offset],
            ]
            .concat();
            if helper("--verify-deposit", &request)? != b"verified\n" {
                return Err(Error::Invalid);
            }
            state.append(record.commitment())?;
            outputs[0].value =
                Amount::from_atoms(amount.checked_add(balance).ok_or(Error::Invalid)?)
                    .map_err(|_| Error::Invalid)?;
            outputs[0].script = state.encode();
            outputs
        } else {
            let coin = context.state.coin(&inputs[0]).ok_or(Error::MissingInput)?;
            let mut state = PoolState::decode(&coin.script)?;
            let record = &bytes[36..36 + RECORD];
            let debit = u64::from_be_bytes(record[..8].try_into().map_err(|_| Error::Invalid)?);
            let payout = &record[8..56];
            let nf = &record[56..88];
            if debit == 0 || debit >= coin.value.atoms() || (debit == 1) != (payout == [0; 48]) {
                return Err(Error::Invalid);
            }
            state.mark(nf.try_into().unwrap(), &bytes[36 + RECORD..])?;
            let request = [
                self.profile.as_slice(),
                &state.root(),
                &bytes[4..36],
                record,
            ]
            .concat();
            let response = helper("--verify-bridge", &request)?;
            if response != b"verified\n" && response != b"verified\r\n" {
                return Err(Error::Invalid);
            }
            for output in record[88..88 + 2 * OUTPUT].chunks_exact(OUTPUT) {
                state.append(output[1..33].try_into().unwrap())?;
            }
            let mut outputs = vec![Output {
                value: Amount::from_atoms(coin.value.atoms() - debit)
                    .map_err(|_| Error::Invalid)?,
                script: state.encode(),
            }];
            if debit > 1 {
                outputs.push(Output {
                    value: Amount::from_atoms(debit - 1).map_err(|_| Error::Invalid)?,
                    script: [b"MPQO".as_slice(), payout].concat(),
                });
            }
            outputs
        };
        Ok(VerifiedTransaction {
            id: id(bytes),
            authorization_digest: id(bytes),
            coinbase_height: None,
            inputs,
            outputs,
            has_shielded_bundle: false,
            ironwood: None,
        })
    }
}

pub(super) fn check_withdrawal(state: &dyn LedgerView, bytes: &[u8], profile: Hash) {
    let tx = id(bytes);
    let pool = state
        .coin(&OutPoint {
            transaction: tx,
            index: 0,
        })
        .unwrap();
    assert_eq!(pool.value.atoms(), 71);
    assert_eq!(PoolState::decode(&pool.script).unwrap().count, 8);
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
    assert_eq!(coin.value.atoms(), 10);

    // The normal PQ verifier must accept a signed spend of the withdrawn coin.
    use monario_pq_consensus::transaction_auth::{
        Authorization, Output as Payment, SpendInput, SpendTransaction, TransactionEffects,
    };
    let effects = TransactionEffects::new(
        vec![Payment {
            key_commitment: recipient,
            value_atoms: 9,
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
    pq_shielded::{
        PqShieldedEncryptedOutput as Record, PqShieldedNote, PqShieldedRecipient,
        PqShieldedTestnetKey,
    },
};

fn receiver(profile: Hash, owner: u32) -> PqShieldedTestnetKey {
    Seed::from_bytes(&[0x60 + owner as u8; 32])
        .unwrap()
        .pq_shielded_testnet_key(Network::Test, profile, 0, Scope::External, 0)
        .unwrap()
}

fn encrypt(profile: Hash, owner: u32, index: u32, amount: u64) -> (Vec<u8>, Vec<u8>) {
    let address = receiver(profile, owner).shielded_address().unwrap();
    let recipient = PqShieldedRecipient::decode(&address, Network::Test, profile).unwrap();
    let sender = Seed::from_bytes(&[0x55; 32])
        .unwrap()
        .pq_shielded_testnet_outgoing_key(Network::Test, profile, 0)
        .unwrap();
    let record = sender.encrypt_output(index, &recipient, amount).unwrap();
    let (enc, ct) = record.outgoing_ciphertext();
    let note = sender
        .open_outgoing_note(index, &record.commitment(), enc, ct)
        .unwrap();
    (
        record.encode(),
        [note.spend_key_commitment().as_slice(), note.rho()].concat(),
    )
}

pub(super) fn generate(profile: Hash, parent: Hash, owner: u32) -> Vec<u8> {
    let (record, opening) = encrypt(profile, owner, 0, 42);
    let request = [
        profile.as_slice(),
        &42u64.to_be_bytes(),
        &record[1..33],
        &opening,
    ]
    .concat();
    let proof = helper("--prove-deposit", &request).unwrap();
    [
        parent.as_slice(),
        &record,
        &(proof.len() as u32).to_be_bytes(),
        &proof,
    ]
    .concat()
}

pub(super) fn deposit(records: &[u8], signed: &[u8]) -> Vec<u8> {
    [b"MPD4".as_slice(), records, signed].concat()
}

#[derive(Default)]
struct History {
    tip: Hash,
    outputs: Vec<(u32, Record)>,
    spent: Vec<Hash>,
}

impl History {
    fn scan(store: &Store) -> Self {
        let mut history = Self::default();
        let chain = store.chain().unwrap();
        for height in 1..=chain.height() {
            let block_id = chain.ancestor(chain.tip(), height).unwrap();
            let bytes = store.authenticated_block_bytes(block_id).unwrap();
            let block =
                monario_chain::wire::decode(&bytes, chain.limits(), chain.verifier()).unwrap();
            for tx in block.transactions {
                let records = if tx.starts_with(b"MPD4") {
                    &tx[36..36 + OUTPUT]
                } else if tx.starts_with(b"MPS4") {
                    history.spent.push(tx[92..124].try_into().unwrap());
                    &tx[124..124 + 2 * OUTPUT]
                } else {
                    continue;
                };
                history.tip = id(&tx);
                for (index, bytes) in records.chunks_exact(OUTPUT).enumerate() {
                    history
                        .outputs
                        .push((index as u32, Record::decode(bytes).unwrap()));
                }
            }
        }
        history
    }

    fn leaves(&self) -> Vec<Hash> {
        self.outputs
            .iter()
            .map(|(_, output)| output.commitment())
            .collect()
    }

    fn recover(&self, key: &PqShieldedTestnetKey) -> Vec<(u32, PqShieldedNote)> {
        key.recover_unspent(
            self.outputs.iter().map(|(i, r)| (*i, r)),
            &self.spent.iter().copied().collect(),
        )
        .unwrap()
    }
}

pub(super) fn spend(store: &Store, profile: Hash, payout: [u8; 48], height: u64) -> Vec<u8> {
    let history = History::scan(store);
    let (owner, position, debit) = match height {
        3 => (0, 0, 1u64),
        4 => (1, 1, 1),
        5 => (1, 3, 11),
        _ => unreachable!(),
    };
    let key = receiver(profile, owner);
    let (_, note) = history
        .recover(&key)
        .into_iter()
        .find(|(p, _)| *p == position)
        .unwrap();
    let nf = key.nullifier(&note, position).unwrap();
    let (anchor, path) = membership(history.leaves(), position as usize);
    let destination = if debit == 1 { [0; 48] } else { payout };
    let mut request = zeroize::Zeroizing::new(
        [
            profile.as_slice(),
            &history.tip,
            &destination,
            &debit.to_be_bytes(),
            &position.to_be_bytes(),
            &note.amount().to_be_bytes(),
            key.spend_secret(),
            note.rho(),
            &anchor,
            &path,
        ]
        .concat(),
    );
    let remainder = note.amount() - debit;
    for (i, amount) in [remainder / 2, remainder - remainder / 2]
        .into_iter()
        .enumerate()
    {
        let (output, opening) = encrypt(profile, i as u32, i as u32, amount);
        request.extend(amount.to_be_bytes());
        request.extend(opening);
        request.extend(output);
    }
    let record = helper("--export-bridge", &request).unwrap();
    assert_eq!(&record[56..88], &nf);
    [
        b"MPS4".as_slice(),
        &history.tip,
        &record,
        &exclusion(&history.spent, nf),
    ]
    .concat()
}

pub(super) fn check_recovery(store: &Store, profile: Hash, expected: u64) {
    let history = History::scan(store);
    let amount = |owner| {
        history
            .recover(&receiver(profile, owner))
            .iter()
            .map(|(_, n)| n.amount())
            .sum::<u64>()
    };
    assert_eq!(amount(2), 0);
    assert_eq!(
        (amount(0), amount(1)),
        if expected == 71 { (45, 26) } else { (40, 42) }
    );
    let coin = store
        .chain()
        .unwrap()
        .ledger()
        .coin(&OutPoint {
            transaction: history.tip,
            index: 0,
        })
        .unwrap();
    assert_eq!(coin.value.atoms(), expected);
    assert_eq!(
        PoolState::decode(&coin.script).unwrap().root(),
        root(history.leaves())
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
