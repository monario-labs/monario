//! Bounded process-test profile only. Pool state lives in one rolling UTXO.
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
const SPEND: usize = 36 + RECORD;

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

pub(super) fn generate(profile: Hash, funding: Hash, payout: [u8; 48]) -> Vec<u8> {
    let records = helper(
        "--export-bridge",
        &[profile.as_slice(), &funding, &payout].concat(),
    )
    .unwrap();
    assert_eq!(records.len(), 64 + 2 * RECORD);
    records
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

pub(super) fn deposit(records: &[u8], signed: &[u8]) -> Vec<u8> {
    [b"MPD3".as_slice(), &records[..64], signed].concat()
}

pub(super) fn spend(records: &[u8], parent: &[u8], height: u64) -> Vec<u8> {
    let start = if height == 2 { 64 } else { 64 + RECORD };
    [
        b"MPS3".as_slice(),
        &id(parent),
        &records[start..start + RECORD],
    ]
    .concat()
}

fn id(bytes: &[u8]) -> Hash {
    Sha256::new()
        .chain_update(b"Monario/bridge-test/id")
        .chain_update(bytes)
        .finalize()
        .into()
}

fn root(mut leaves: Vec<Hash>) -> Hash {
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
        leaves = leaves
            .chunks(2)
            .map(|c| pair(c[0], c.get(1).copied().unwrap_or(empty)))
            .collect();
        empty = pair(empty, empty);
    }
    leaves[0]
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
            id(b"bounded-bridge-v3")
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
        if self.enabled && bytes.starts_with(b"MPD3") {
            let signed = bytes.get(68..).ok_or(Error::Invalid)?;
            if !signed.starts_with(b"MPST") {
                return Err(Error::Invalid);
            }
            return Ok(68 + self.base.transaction_length(signed)?);
        }
        if self.enabled && bytes.starts_with(b"MPS3") {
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
        if self.enabled && bytes.starts_with(b"MPD3") {
            return self.base.transaction_references(&bytes[68..]);
        }
        if self.enabled && bytes.starts_with(b"MPS3") {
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
        if !self.enabled || !(bytes.starts_with(b"MPD3") || bytes.starts_with(b"MPS3")) {
            return self.base.verify(bytes, context);
        }
        let inputs = self.transaction_references(bytes)?;
        let outputs = if bytes.starts_with(b"MPD3") {
            let tx = TestnetVerifier::new(deposit_profile(self.profile))
                .map_err(|_| Error::Invalid)?
                .verify(&bytes[68..], context)?;
            if inputs.len() != 1
                || inputs[0].index != 0
                || tx.outputs.len() != 2
                || tx.outputs[0].script != [b"MPQO".as_slice(), &lock(&bytes[4..68])].concat()
            {
                return Err(Error::Invalid);
            }
            let mut outputs = tx.outputs;
            let commitment: Hash = Sha256::new()
                .chain_update(b"MNN1")
                .chain_update(self.profile)
                .chain_update(outputs[0].value.atoms().to_be_bytes())
                .chain_update(&bytes[4..68])
                .finalize()
                .into();
            outputs[0].script = [b"POOL".as_slice(), &inputs[0].transaction, &commitment].concat();
            outputs
        } else {
            let coin = context.state.coin(&inputs[0]).ok_or(Error::MissingInput)?;
            // Bounded to two spends in this fixture. Each adds two leaves and one nullifier.
            if !coin.script.starts_with(b"POOL") || !matches!(coin.script.len(), 68 | 164) {
                return Err(Error::Invalid);
            }
            let count = (coin.script.len() - 68) / 96;
            let pool = &coin.script[4..36];
            let (leaves, spent) = coin.script[36..].split_at(32 + 64 * count);
            let record = &bytes[36..];
            let debit = u64::from_be_bytes(record[..8].try_into().map_err(|_| Error::Invalid)?);
            let payout = &record[8..56];
            let nf = &record[56..88];
            if debit == 0
                || debit >= coin.value.atoms()
                || (debit == 1) != (payout == [0; 48])
                || spent.chunks_exact(32).any(|old| old == nf)
            {
                return Err(Error::Invalid);
            }
            let anchor = root(
                leaves
                    .chunks_exact(32)
                    .map(|chunk| chunk.try_into().expect("fixed width"))
                    .collect(),
            );
            let request = [self.profile.as_slice(), &anchor, pool, record].concat();
            let response = helper("--verify-bridge", &request)?;
            if response != b"verified\n" && response != b"verified\r\n" {
                return Err(Error::Invalid);
            }
            let mut outputs = vec![Output {
                value: Amount::from_atoms(coin.value.atoms() - debit)
                    .map_err(|_| Error::Invalid)?,
                script: [
                    b"POOL".as_slice(),
                    pool,
                    leaves,
                    &record[89..121],
                    &record[2442..2474],
                    spent,
                    nf,
                ]
                .concat(),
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
    assert_eq!(pool.value.atoms(), 30);
    assert_eq!(pool.script.len(), 260);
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
        height: 5,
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
