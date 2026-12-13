//! Isolated node profile. One rolling UTXO commits to the shared pool.
use monario_chain::{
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

pub(crate) type Hash = [u8; 32];
const RECORD: usize = 88 + 2 * 2353 + 385776;
pub(crate) const PATH: usize = 256 * 32;
const SPEND: usize = 36 + RECORD + PATH;
pub(crate) const OUTPUT: usize = 2353;
const PREFIX: usize = 36 + OUTPUT + 4;

pub(crate) fn pair(domain: &[u8; 4], a: Hash, b: Hash) -> Hash {
    Sha256::new()
        .chain_update(domain)
        .chain_update(a)
        .chain_update(b)
        .finalize()
        .into()
}

pub(crate) struct PoolState {
    pub(crate) count: u32,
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
    pub(crate) fn encode(&self) -> Vec<u8> {
        [
            b"MPF4".as_slice(),
            &self.count.to_be_bytes(),
            self.frontier.as_flattened(),
            &self.spent,
        ]
        .concat()
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, Error> {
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

    pub(crate) fn append(&mut self, mut leaf: Hash) -> Result<(), Error> {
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

    pub(crate) fn root(&self) -> Hash {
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
    pub(crate) fn mark(&mut self, nf: Hash, path: &[u8]) -> Result<(), Error> {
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

#[cfg(not(test))]
pub(crate) fn pinned_helper() -> Result<std::path::PathBuf, Error> {
    let expected = option_env!("MONARIO_PQ_VERIFIER_SHA256").ok_or(Error::BackendUnavailable)?;
    let path = std::env::current_exe()
        .map_err(|_| Error::BackendUnavailable)?
        .with_file_name(format!("spend-membership{}", std::env::consts::EXE_SUFFIX));
    let mut file = std::fs::File::open(&path).map_err(|_| Error::BackendUnavailable)?;
    let mut hash = Sha256::new();
    std::io::copy(&mut file, &mut hash).map_err(|_| Error::BackendUnavailable)?;
    if format!("{:x}", hash.finalize()) != expected {
        return Err(Error::BackendUnavailable);
    }
    Ok(path)
}

/// Only fixed proving operations can be requested by the local wallet.
pub fn prove(mode: &str, witness: &[u8]) -> Option<Vec<u8>> {
    match mode {
        "--export-bridge" | "--export-exit" | "--prove-deposit" | "--prove-batch" => {
            helper(mode, witness).ok()
        }
        _ => None,
    }
}

pub(crate) fn helper(mode: &str, bytes: &[u8]) -> Result<Vec<u8>, Error> {
    #[cfg(not(test))]
    let path = pinned_helper()?;
    #[cfg(test)]
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tools/pq-shielded-prototype/target/debug")
        .join(format!("spend-membership{}", std::env::consts::EXE_SUFFIX));
    run_worker(
        Command::new(path).arg(mode),
        bytes,
        std::time::Duration::from_secs(60),
    )
}

// The prover may hold a note secret. Never inherit wallet environment variables,
// a writable working directory shared with other jobs, or diagnostic streams.
fn run_worker(
    command: &mut Command,
    bytes: &[u8],
    timeout: std::time::Duration,
) -> Result<Vec<u8>, Error> {
    use std::{
        io::Read,
        time::{Duration, Instant},
    };
    const LIMIT: usize = 900_000;
    if bytes.len() > LIMIT {
        return Err(Error::Invalid);
    }
    let dir = tempfile::tempdir().map_err(|_| Error::BackendUnavailable)?;
    command
        .env_clear()
        .current_dir(dir.path())
        .env("RAYON_NUM_THREADS", "2")
        .env("TMP", dir.path())
        .env("TEMP", dir.path())
        .env("TMPDIR", dir.path());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
        // CreateProcessW needs the local app data path to resolve an AppContainer.
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            command.env("LOCALAPPDATA", local);
        }
        if let Some(root) = std::env::var_os("SystemRoot") {
            command.env("SystemRoot", root);
        }
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Error::BackendUnavailable)?;
    let mut stdin = child.stdin.take().ok_or(Error::BackendUnavailable)?;
    let stdout = child.stdout.take().ok_or(Error::BackendUnavailable)?;
    std::thread::scope(|scope| {
        let writer = scope.spawn(move || stdin.write_all(bytes));
        let reader = scope.spawn(move || {
            let mut output = Vec::new();
            stdout
                .take(LIMIT as u64 + 1)
                .read_to_end(&mut output)
                .map(|_| output)
        });
        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                _ => {
                    let _ = child.kill();
                    child.wait().map_err(|_| Error::BackendUnavailable)?;
                    return Err(Error::BackendUnavailable);
                }
            }
        };
        writer
            .join()
            .map_err(|_| Error::BackendUnavailable)?
            .map_err(|_| Error::Invalid)?;
        let result = reader
            .join()
            .map_err(|_| Error::BackendUnavailable)?
            .map_err(|_| Error::BackendUnavailable)?;
        if !status.success() || result.len() > LIMIT {
            return Err(Error::Invalid);
        }
        Ok(result)
    })
}

pub(crate) fn deposit_profile(profile: Hash) -> Hash {
    id(&[b"deposit".as_slice(), &profile].concat())
}

pub(crate) fn lock(opening: &[u8]) -> [u8; 48] {
    Sha384::new()
        .chain_update(b"Monario/bridge-test/deposit")
        .chain_update(opening)
        .finalize()
        .into()
}

pub(crate) fn id(bytes: &[u8]) -> Hash {
    Sha256::new()
        .chain_update(b"Monario/bridge-test/id")
        .chain_update(bytes)
        .finalize()
        .into()
}

pub struct Verifier {
    base: TestnetVerifier,
    profile: Hash,
    enabled: bool,
}

/// Reconstruct the pool strictly from authenticated active-chain blocks.
pub fn scan(
    store: &monario_chain::storage::DurableChain<Verifier>,
) -> Result<monario_wallet::pq_shielded::PoolHistory, Error> {
    scan_indexed(store).map(|(history, _)| history)
}

/// Return the creating block height and transaction ID for each canonical note.
pub fn scan_indexed(
    store: &monario_chain::storage::DurableChain<Verifier>,
) -> Result<(monario_wallet::pq_shielded::PoolHistory, Vec<(u64, Hash)>), Error> {
    let mut origins = Vec::new();
    let mut history = monario_wallet::pq_shielded::PoolHistory::default();
    let chain = store.chain().map_err(|_| Error::BackendUnavailable)?;
    if !chain.verifier().enabled {
        return Err(Error::Invalid);
    }
    for height in 1..=chain.height() {
        let block_id = chain
            .ancestor(chain.tip(), height)
            .map_err(|_| Error::Invalid)?;
        let bytes = store
            .authenticated_block_bytes(block_id)
            .map_err(|_| Error::BackendUnavailable)?;
        let block = monario_chain::wire::decode(&bytes, chain.limits(), chain.verifier())
            .map_err(|_| Error::Invalid)?;
        for tx in block.transactions {
            history.apply_verified(&tx).map_err(|_| Error::Invalid)?;
            origins.resize(history.output_count(), (height, history.tip()));
        }
    }
    Ok((history, origins))
}

impl Verifier {
    /// Select the isolated v5 rules for a pinned testnet profile.
    pub fn shielded(profile: Hash) -> Result<Self, Error> {
        Ok(Self {
            base: TestnetVerifier::new(profile).map_err(|_| Error::Invalid)?,
            profile,
            enabled: true,
        })
    }

    pub(crate) fn new(profile: Hash, enabled: bool) -> Self {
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
            id(b"shared-pool-v5-batch")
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
        if self.enabled && bytes.starts_with(b"MPB5") {
            return monario_wallet::pq_shielded::batch_layout(bytes)
                .map(|(_, _, end)| end)
                .map_err(|_| Error::Invalid);
        }
        if self.enabled && bytes.starts_with(b"MPE5") {
            let size = u32::from_be_bytes(
                bytes
                    .get(124..128)
                    .ok_or(Error::Invalid)?
                    .try_into()
                    .unwrap(),
            ) as usize;
            if !(1..=390_000).contains(&size) || bytes.len() < 128 + size + PATH {
                return Err(Error::Invalid);
            }
            return Ok(128 + size + PATH);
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
        if self.enabled
            && (bytes.starts_with(b"MPE5")
                || bytes.starts_with(b"MPB5")
                || bytes.starts_with(b"MPS4"))
        {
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
        let batch = bytes.starts_with(b"MPB5");
        let exit = batch || bytes.starts_with(b"MPE5");
        if !self.enabled || !(exit || bytes.starts_with(b"MPD4") || bytes.starts_with(b"MPS4")) {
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
            let end = bytes.len() - PATH;
            let record = &bytes[36..end];
            let debit = u64::from_be_bytes(record[..8].try_into().map_err(|_| Error::Invalid)?);
            let payout = &record[8..56];
            let nf = &record[56..88];
            if debit == 0
                || debit > coin.value.atoms()
                || (exit && debit <= 1)
                || (!exit && debit >= coin.value.atoms())
                || (debit == 1) != (payout == [0; 48])
            {
                return Err(Error::Invalid);
            }
            let response = if batch {
                let (offset, paths, _) =
                    monario_wallet::pq_shielded::batch_layout(bytes).map_err(|_| Error::Invalid)?;
                for (nf, path) in bytes[93..offset]
                    .chunks_exact(32)
                    .zip(bytes[paths..].chunks_exact(PATH))
                {
                    state.mark(nf.try_into().map_err(|_| Error::Invalid)?, path)?;
                }
                let request = [
                    self.profile.as_slice(),
                    &state.root(),
                    &bytes[4..offset],
                    &bytes[offset + 4..paths],
                ]
                .concat();
                helper("--verify-batch", &request)?
            } else {
                state.mark(nf.try_into().unwrap(), &bytes[end..])?;
                let request = [
                    self.profile.as_slice(),
                    &state.root(),
                    &bytes[4..36],
                    &record[..88],
                    &record[if exit { 92 } else { 88 }..],
                ]
                .concat();
                helper(
                    if exit {
                        "--verify-exit"
                    } else {
                        "--verify-bridge"
                    },
                    &request,
                )?
            };
            if response != b"verified\n" && response != b"verified\r\n" {
                return Err(Error::Invalid);
            }
            if !exit {
                for output in record[88..88 + 2 * OUTPUT].chunks_exact(OUTPUT) {
                    state.append(output[1..33].try_into().unwrap())?;
                }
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

#[cfg(test)]
#[test]
fn pq_worker_deadline_and_input_limit() {
    use std::time::{Duration, Instant};
    fn child() -> Command {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", "pq_pool::pq_worker_wait", "--ignored"]);
        cmd
    }
    assert!(matches!(
        run_worker(&mut child(), &vec![0; 900_001], Duration::from_secs(1)),
        Err(Error::Invalid)
    ));
    let start = Instant::now();
    assert!(matches!(
        run_worker(&mut child(), &[], Duration::from_millis(150)),
        Err(Error::BackendUnavailable)
    ));
    assert!(start.elapsed() < Duration::from_secs(5));
}

#[cfg(test)]
#[test]
#[ignore = "child process for proof deadline test"]
fn pq_worker_wait() {
    std::thread::sleep(std::time::Duration::from_secs(10));
}
