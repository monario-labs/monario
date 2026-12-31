//! Testnet-only ML-KEM receiver derivation and encrypted note recovery.

mod nullifier;

use hpke::{
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305,
    kdf::KdfShake128, kem::MlKem768,
};
use sha2::{Digest, Sha256};
use std::io::{Cursor, Read};
use zeroize::Zeroizing;

use super::{Error, Network, Scope, Seed, prf};

const KEY_DOMAIN: &[u8] = b"Monario/PQ-shielded-wallet-key/v1\0";
const SPEND_KEY_DOMAIN: &[u8] = b"Monario/PQ-shielded-spend-key/v1\0";
const OUTGOING_KEY_DOMAIN: &[u8] = b"Monario/PQ-shielded-outgoing-key/v1\0";

/// A verified shielded-pool delta containing nullifiers and indexed outputs.
pub type PqShieldedDelta = (Vec<Hash>, Vec<(u32, PqShieldedEncryptedOutput)>);
const NOTE_INFO: &[u8] = b"Monario/testnet/pq-note-encryption/v1";
const OUTGOING_NOTE_INFO: &[u8] = b"Monario/testnet/pq-outgoing-note-encryption/v1";
const SPEND_KEY_COMMITMENT_DOMAIN: [u8; 4] = *b"MNK1";
const NOTE_DOMAIN: [u8; 4] = *b"MNN1";
const NOTE_BYTES: usize = 40;
const OUTGOING_NOTE_BYTES: usize = NOTE_BYTES + 32;

type Hash = [u8; 32];

fn pool_id(data: &[u8]) -> Hash {
    Sha256::new()
        .chain_update(b"Monario/bridge-test/id")
        .chain_update(data)
        .finalize()
        .into()
}

fn exclusion(spent: &[Hash], mut key: Hash) -> Vec<u8> {
    use std::collections::BTreeMap;
    let pair = |a: Hash, b: Hash| -> Hash {
        Sha256::new()
            .chain_update(b"MNS4")
            .chain_update(a)
            .chain_update(b)
            .finalize()
            .into()
    };
    let mut nodes: BTreeMap<_, _> = spent.iter().map(|nf| (*nf, pool_id(nf))).collect();
    let mut empty = [0; 32];
    let mut path = Vec::with_capacity(8192);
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
                (p, pair(get(p), get(sibling(p))))
            })
            .collect();
        key = parent(key);
        empty = pair(empty, empty);
    }
    path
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

/// One validated transparent input and a separately derived change key.
#[cfg(feature = "pq-testnet")]
pub struct DepositFunding<'a> {
    /// Spending key for the selected output.
    pub key: &'a super::PqTransparentKey,
    /// Fresh internal key for change.
    pub change: &'a super::PqTransparentKey,
    /// Transaction identifier from the active chain.
    pub transaction: Hash,
    /// Index of the selected output.
    pub index: u32,
    /// Validated value of the selected output in atoms.
    pub value: u64,
    /// Fee in atoms.
    pub fee: u64,
    /// First height at which the authorization expires.
    pub expiry: u64,
}

/// Rebuild from consensus-verified transactions in canonical block order.
/// On a fork discard this snapshot and replay the replacement history.
#[derive(Clone, Default)]
pub struct PoolHistory {
    tip: [u8; 32],
    outputs: Vec<(u32, PqShieldedEncryptedOutput)>,
    spent: Vec<[u8; 32]>,
}

/// Validate the bounded wire layout before slicing a batch from a block.
pub fn batch_layout(bytes: &[u8]) -> Result<(usize, usize, usize), Error> {
    let count = usize::from(*bytes.get(92).ok_or(Error::Derivation)?);
    if !(2..=4).contains(&count) || !bytes.starts_with(b"MPB5") {
        return Err(Error::Derivation);
    }
    let offset = 93 + 32 * count;
    let size = u32::from_be_bytes(
        bytes
            .get(offset..offset + 4)
            .ok_or(Error::Derivation)?
            .try_into()
            .map_err(|_| Error::Derivation)?,
    ) as usize;
    if !(1..=850000).contains(&size) {
        return Err(Error::Derivation);
    }
    let paths = offset + 4 + size;
    let end = paths + count * 8192;
    if bytes.len() < end
        || (1..count)
            .any(|i| bytes[93 + (i - 1) * 32..93 + i * 32] >= bytes[93 + i * 32..125 + i * 32])
    {
        return Err(Error::Derivation);
    }
    Ok((offset, paths, end))
}

impl PoolHistory {
    /// Encode the public pool projection for an authenticated wallet scan cache.
    pub fn encode_cache(&self) -> Result<Vec<u8>, Error> {
        let output_count = u32::try_from(self.outputs.len()).map_err(|_| Error::Derivation)?;
        let spent_count = u32::try_from(self.spent.len()).map_err(|_| Error::Derivation)?;
        let encoded_size = 48_usize
            .checked_add(
                self.outputs
                    .len()
                    .checked_mul(5 + PqShieldedEncryptedOutput::SIZE)
                    .ok_or(Error::Derivation)?,
            )
            .and_then(|size| size.checked_add(self.spent.len().checked_mul(32)?))
            .ok_or(Error::Derivation)?;
        if encoded_size > crate::storage::SCAN_CACHE_MAX_BYTES {
            return Err(Error::Derivation);
        }
        let mut encoded = Vec::with_capacity(encoded_size);
        encoded.extend(b"MONPQPH1");
        encoded.extend(self.tip);
        encoded.extend(output_count.to_le_bytes());
        for (index, output) in &self.outputs {
            encoded.extend(index.to_le_bytes());
            encoded.push(1);
            encoded.extend(output.commitment);
            encoded.extend(&output.recipient_encapsulated_key);
            encoded.extend(&output.recipient_ciphertext);
            encoded.extend(&output.outgoing_encapsulated_key);
            encoded.extend(&output.outgoing_ciphertext);
        }
        encoded.extend(spent_count.to_le_bytes());
        for nullifier in &self.spent {
            encoded.extend(nullifier);
        }
        Ok(encoded)
    }

    /// Decode a bounded pool projection from the authenticated wallet cache.
    pub fn decode_cache(encoded: &[u8]) -> Result<Self, Error> {
        if encoded.len() > crate::storage::SCAN_CACHE_MAX_BYTES {
            return Err(Error::Derivation);
        }
        let mut reader = Cursor::new(encoded);
        let mut magic = [0; 8];
        reader
            .read_exact(&mut magic)
            .map_err(|_| Error::Derivation)?;
        if &magic != b"MONPQPH1" {
            return Err(Error::Derivation);
        }
        let mut tip = [0; 32];
        reader.read_exact(&mut tip).map_err(|_| Error::Derivation)?;
        let mut count = [0; 4];
        reader
            .read_exact(&mut count)
            .map_err(|_| Error::Derivation)?;
        let output_count = u32::from_le_bytes(count) as usize;
        if output_count > (encoded.len() / (4 + PqShieldedEncryptedOutput::SIZE)) {
            return Err(Error::Derivation);
        }
        let mut outputs = Vec::with_capacity(output_count);
        for _ in 0..output_count {
            let mut index = [0; 4];
            reader
                .read_exact(&mut index)
                .map_err(|_| Error::Derivation)?;
            let start = reader.position() as usize;
            let end = start
                .checked_add(PqShieldedEncryptedOutput::SIZE)
                .ok_or(Error::Derivation)?;
            let bytes = encoded.get(start..end).ok_or(Error::Derivation)?;
            reader.set_position(end as u64);
            outputs.push((
                u32::from_le_bytes(index),
                PqShieldedEncryptedOutput::decode(bytes)?,
            ));
        }
        reader
            .read_exact(&mut count)
            .map_err(|_| Error::Derivation)?;
        let spent_count = u32::from_le_bytes(count) as usize;
        if spent_count > encoded.len() / 32 {
            return Err(Error::Derivation);
        }
        let mut spent = Vec::with_capacity(spent_count);
        for _ in 0..spent_count {
            let mut nullifier = [0; 32];
            reader
                .read_exact(&mut nullifier)
                .map_err(|_| Error::Derivation)?;
            spent.push(nullifier);
        }
        if reader.position() as usize != encoded.len() {
            return Err(Error::Derivation);
        }
        Ok(Self {
            tip,
            outputs,
            spent,
        })
    }

    /// Extract only this transaction's nullifiers and ciphertexts after consensus verification.
    /// The caller tracks the global note positions across blocks.
    pub fn verified_delta(tx: &[u8]) -> Result<PqShieldedDelta, Error> {
        let mut delta = Self::default();
        if matches!(tx.get(..4), Some(b"MPD4" | b"MPS4" | b"MPE5" | b"MPB5")) {
            delta.tip = tx
                .get(4..36)
                .ok_or(Error::Derivation)?
                .try_into()
                .map_err(|_| Error::Derivation)?;
            delta.apply_verified(tx)?;
        }
        Ok((delta.spent, delta.outputs))
    }

    /// Apply only a transaction from the authenticated v5 chain.
    pub fn apply_verified(&mut self, tx: &[u8]) -> Result<(), Error> {
        let size = |offset: usize| -> Result<usize, Error> {
            Ok(u32::from_be_bytes(
                tx.get(offset..offset + 4)
                    .ok_or(Error::Derivation)?
                    .try_into()
                    .map_err(|_| Error::Derivation)?,
            ) as usize)
        };
        let deposit = tx.starts_with(b"MPD4");
        if tx.starts_with(b"MPB5") {
            let (offset, _, end) = batch_layout(tx)?;
            if tx.len() != end || tx[4..36] != self.tip {
                return Err(Error::Derivation);
            }
            for chunk in tx[93..offset].chunks_exact(32) {
                self.spent
                    .push(chunk.try_into().map_err(|_| Error::Derivation)?);
            }
            self.tip = pool_id(tx);
            return Ok(());
        }
        if tx.len() > 400_000 && (deposit || tx.starts_with(b"MPS4") || tx.starts_with(b"MPE5")) {
            return Err(Error::Derivation);
        }
        let records = if deposit {
            let len = size(2389)?;
            if !(1..=380_000).contains(&len) || tx.get(2393 + len..2397 + len) != Some(b"MPST") {
                return Err(Error::Derivation);
            }
            tx.get(36..2389)
        } else if tx.starts_with(b"MPS4") {
            if tx.len() != 398798 {
                return Err(Error::Derivation);
            }
            tx.get(124..4830)
        } else if tx.starts_with(b"MPE5") {
            let len = size(124)?;
            if !(1..=390_000).contains(&len) || tx.len() != 128 + len + 8192 {
                return Err(Error::Derivation);
            }
            tx.get(124..124)
        } else {
            return Ok(());
        }
        .ok_or(Error::Derivation)?;
        if tx[4..36] != self.tip {
            return Err(Error::Derivation);
        }
        let decoded = records
            .chunks_exact(2353)
            .enumerate()
            .map(|(index, bytes)| Ok((index as u32, PqShieldedEncryptedOutput::decode(bytes)?)))
            .collect::<Result<Vec<_>, Error>>()?;
        if !deposit {
            self.spent
                .push(tx[92..124].try_into().map_err(|_| Error::Derivation)?);
        }
        self.outputs.extend(decoded);
        self.tip = pool_id(tx);
        Ok(())
    }

    /// Apply one consensus-verified transaction and return only the new pool
    /// records it added. This avoids parsing the same transaction twice during
    /// an incremental wallet scan.
    pub fn apply_verified_delta(&mut self, tx: &[u8]) -> Result<PqShieldedDelta, Error> {
        let spent_start = self.spent.len();
        let output_start = self.outputs.len();
        self.apply_verified(tx)?;
        Ok((
            self.spent[spent_start..].to_vec(),
            self.outputs[output_start..].to_vec(),
        ))
    }

    /// Withdraw two to four whole notes in one atomic payment. Only the
    /// aggregate debit is public. The trusted local prover receives secret material.
    pub fn withdraw_notes(
        &self,
        positions: &[(&PqShieldedTestnetKey, u32)],
        address: &str,
        prove: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
    ) -> Result<Vec<u8>, Error> {
        if !(2..=4).contains(&positions.len()) {
            return Err(Error::Derivation);
        }
        let key = positions[0].0;
        let destination =
            monario_address::pq::PqAddress::decode(address, key.network(), key.profile())
                .map_err(|_| Error::Derivation)?
                .key_commitment();
        let mut selected = std::collections::BTreeMap::new();
        let mut total = 0u64;
        for &(owner, pos) in positions {
            if owner.profile() != key.profile() || owner.network() != key.network() {
                return Err(Error::Derivation);
            }
            let (index, record) = self.outputs.get(pos as usize).ok_or(Error::Derivation)?;
            let (enc, ct) = record.recipient_ciphertext();
            let note = owner.open_note(*index, &record.commitment(), enc, ct)?;
            let nf = owner.nullifier(&note, pos)?;
            if self.spent.contains(&nf) {
                return Err(Error::Derivation);
            }
            total = total.checked_add(note.amount()).ok_or(Error::Derivation)?;
            selected.insert(nf, (owner, pos, note));
        }
        if selected.len() != positions.len() || total <= 1 {
            return Err(Error::Derivation);
        }
        let mut tx = [
            b"MPB5".as_slice(),
            &self.tip,
            &total.to_be_bytes(),
            &destination,
            &[positions.len() as u8],
        ]
        .concat();
        let mut spent = self.spent.clone();
        let mut paths = Vec::new();
        for nf in selected.keys() {
            tx.extend(nf);
            paths.extend(exclusion(&spent, *nf));
            spent.push(*nf);
        }
        let mut witness = Zeroizing::new(Vec::with_capacity(5000));
        for (key, pos, note) in selected.values() {
            let (root, path) = membership(self.leaves(), *pos as usize);
            if witness.is_empty() {
                witness.extend(key.profile());
                witness.extend(root);
                witness.extend(&tx[4..]);
            }
            witness.extend(pos.to_be_bytes());
            witness.extend(note.amount().to_be_bytes());
            witness.extend(key.spend_secret());
            witness.extend(note.rho());
            witness.extend(path);
        }
        let proof = prove(&witness).ok_or(Error::Derivation)?;
        if !(1..=850000).contains(&proof.len()) {
            return Err(Error::Derivation);
        }
        tx.extend((proof.len() as u32).to_be_bytes());
        tx.extend(proof);
        tx.extend(paths);
        Ok(tx)
    }

    /// Withdraw one entire note minus the fixed one-atom fee. The trusted local
    /// prover receives the private witness and must never log or transmit it.
    /// Submit only through a node that independently verifies the returned proof.
    pub fn withdraw_note(
        &self,
        key: &PqShieldedTestnetKey,
        position: u32,
        address: &str,
        prove: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
    ) -> Result<Vec<u8>, Error> {
        let destination =
            monario_address::pq::PqAddress::decode(address, key.network(), key.profile())
                .map_err(|_| Error::Derivation)?
                .key_commitment();
        self.build_spend(key, position, destination, None, prove)
    }

    /// Send one note into two private outputs. Amounts must total the note less
    /// the fixed fee. The trusted local prover receives the private witness.
    pub fn send_private(
        &self,
        key: &PqShieldedTestnetKey,
        position: u32,
        sender: &PqShieldedOutgoingViewKey,
        payments: [(&PqShieldedRecipient, u64); 2],
        prove: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
    ) -> Result<Vec<u8>, Error> {
        self.build_spend(key, position, [0; 48], Some((sender, payments)), prove)
    }

    fn build_spend(
        &self,
        key: &PqShieldedTestnetKey,
        position: u32,
        destination: [u8; 48],
        outputs: Option<(&PqShieldedOutgoingViewKey, [(&PqShieldedRecipient, u64); 2])>,
        prove: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
    ) -> Result<Vec<u8>, Error> {
        let (_, note) = self
            .recover(key)?
            .into_iter()
            .find(|(p, _)| *p == position)
            .ok_or(Error::Derivation)?;
        if note.amount() <= 1 {
            return Err(Error::Derivation);
        }
        let nf = key.nullifier(&note, position)?;
        let (root, path) = membership(self.leaves(), position as usize);
        let debit = if outputs.is_none() { note.amount() } else { 1 };
        let amount = debit.to_be_bytes();
        let mut request = Zeroizing::new(Vec::with_capacity(6400));
        for field in [
            key.profile().as_slice(),
            &self.tip,
            &destination,
            &amount,
            &position.to_be_bytes(),
            &note.amount().to_be_bytes(),
            key.spend_secret(),
            note.rho(),
            &root,
            &path,
        ] {
            request.extend_from_slice(field);
        }
        let mut expected = Vec::new();
        if let Some((sender, mut payments)) = outputs {
            if sender.profile() != key.profile()
                || sender.network() != key.network()
                || payments[0].1.checked_add(payments[1].1) != Some(note.amount() - 1)
            {
                return Err(Error::Derivation);
            }
            // Choose the change slot before encryption binds the output index.
            if getrandom::u32().map_err(|_| Error::Crypto)? & 1 != 0 {
                payments.swap(0, 1);
            }
            for (i, (recipient, value)) in payments.into_iter().enumerate() {
                let output = sender.encrypt_output(i as u32, recipient, value)?;
                let (enc, ct) = output.outgoing_ciphertext();
                let opening = sender.open_outgoing_note(i as u32, &output.commitment(), enc, ct)?;
                request.extend(value.to_be_bytes());
                request.extend(opening.spend_key_commitment());
                request.extend(opening.rho());
                let encoded = output.encode();
                request.extend(&encoded);
                expected.extend(encoded);
            }
        }
        let record = prove(&request).ok_or(Error::Derivation)?;
        if record.len() < 88
            || record[..8] != amount
            || record[8..56] != destination
            || record[56..88] != nf
        {
            return Err(Error::Derivation);
        }
        let tag = if outputs.is_some() {
            if record.len() != 88 + 4706 + 385776 || record[88..4794] != expected {
                return Err(Error::Derivation);
            }
            b"MPS4"
        } else {
            let len = u32::from_be_bytes(
                record
                    .get(88..92)
                    .ok_or(Error::Derivation)?
                    .try_into()
                    .map_err(|_| Error::Derivation)?,
            ) as usize;
            if !(1..=390_000).contains(&len) || record.len() != 92 + len {
                return Err(Error::Derivation);
            }
            b"MPE5"
        };
        Ok([
            tag.as_slice(),
            &self.tip,
            &record,
            &exclusion(&self.spent, nf),
        ]
        .concat())
    }

    /// Construct and authorize a v5 deposit using a trusted local prover.
    /// Never return public change to the input address. The node independently
    /// checks the selected outpoint, amount, signature, fee and proof.
    #[cfg(feature = "pq-testnet")]
    pub fn deposit(
        &self,
        funding: DepositFunding<'_>,
        sender: &PqShieldedOutgoingViewKey,
        recipient: &PqShieldedRecipient,
        amount: u64,
        prove: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
    ) -> Result<Vec<u8>, Error> {
        use monario_pq_consensus::transaction_auth::{
            Authorization, Output, SpendInput, SpendTransaction, TransactionEffects,
        };
        let change = funding
            .value
            .checked_sub(amount)
            .and_then(|v| v.checked_sub(funding.fee))
            .filter(|v| *v > 0)
            .ok_or(Error::Derivation)?;
        for key in [funding.key, funding.change] {
            if key.profile != sender.profile() || key.address().network() != sender.network() {
                return Err(Error::Derivation);
            }
        }
        if funding.key.address() == funding.change.address() {
            return Err(Error::Derivation);
        }
        let prefix = self.deposit_prefix(sender, recipient, amount, prove)?;
        let lock = sha2::Sha384::new()
            .chain_update(b"Monario/bridge-test/deposit")
            .chain_update(&prefix)
            .finalize()
            .into();
        let effects = TransactionEffects::new(
            vec![
                Output {
                    key_commitment: lock,
                    value_atoms: amount,
                },
                Output {
                    key_commitment: funding.change.address().key_commitment(),
                    value_atoms: change,
                },
            ],
            funding.fee,
            funding.expiry,
        )
        .map_err(|_| Error::Derivation)?;
        let domain = pool_id(&[b"deposit".as_slice(), &sender.profile()].concat());
        let authorization = Authorization::sign(
            funding.key.signing_key(),
            domain,
            funding.transaction,
            funding.index,
            &effects,
        )
        .map_err(|_| Error::Derivation)?;
        let signed = SpendTransaction::new(
            vec![SpendInput {
                previous_transaction: funding.transaction,
                previous_index: funding.index,
                authorization,
            }],
            effects,
        )
        .and_then(|tx| tx.encode())
        .map_err(|_| Error::Derivation)?;
        Ok([b"MPD4".as_slice(), &prefix, &signed].concat())
    }

    /// Prepare the signed payload prefix for a transparent deposit. The
    /// transparent authorization must commit to this exact prefix and amount.
    pub fn deposit_prefix(
        &self,
        sender: &PqShieldedOutgoingViewKey,
        recipient: &PqShieldedRecipient,
        amount: u64,
        prove: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
    ) -> Result<Vec<u8>, Error> {
        let output = sender.encrypt_output(0, recipient, amount)?;
        let (enc, ct) = output.outgoing_ciphertext();
        let opening = sender.open_outgoing_note(0, &output.commitment(), enc, ct)?;
        let request = Zeroizing::new(
            [
                sender.profile().as_slice(),
                &amount.to_be_bytes(),
                &output.commitment(),
                opening.spend_key_commitment().as_slice(),
                opening.rho(),
            ]
            .concat(),
        );
        let proof = prove(&request).ok_or(Error::Derivation)?;
        if !(1..=380_000).contains(&proof.len()) {
            return Err(Error::Derivation);
        }
        Ok([
            self.tip.as_slice(),
            &output.encode(),
            &(proof.len() as u32).to_be_bytes(),
            &proof,
        ]
        .concat())
    }

    /// Sum unspent private notes in the requested account and bounded receiver ranges.
    pub fn account_balance(
        &self,
        seed: &Seed,
        network: Network,
        profile: Hash,
        account: u32,
        external: u32,
        internal: u32,
    ) -> Result<u64, Error> {
        self.account_notes(seed, network, profile, account, external, internal)?
            .into_iter()
            .try_fold(0u64, |total, (_, value)| {
                total.checked_add(value).ok_or(Error::Derivation)
            })
    }

    /// Number of leaves in the current authenticated history.
    pub fn output_count(&self) -> usize {
        self.outputs.len()
    }

    /// Return only canonical unspent positions and values for the wallet UI.
    pub fn account_notes(
        &self,
        seed: &Seed,
        network: Network,
        profile: Hash,
        account: u32,
        external: u32,
        internal: u32,
    ) -> Result<Vec<(u32, u64)>, Error> {
        if external > 10_000 || internal > 10_000 || external + internal == 0 {
            return Err(Error::Index);
        }
        let mut notes = Vec::new();
        for (scope, count) in [(Scope::External, external), (Scope::Internal, internal)] {
            for index in 0..count {
                let key = seed.pq_shielded_testnet_key(network, profile, account, scope, index)?;
                for (position, note) in self.recover(&key)? {
                    notes.push((position, note.amount()));
                }
            }
        }
        Ok(notes)
    }

    /// Latest shared output transaction identifier.
    pub fn tip(&self) -> [u8; 32] {
        self.tip
    }

    /// Canonical note commitments in tree order.
    pub fn leaves(&self) -> Vec<[u8; 32]> {
        self.outputs.iter().map(|(_, o)| o.commitment()).collect()
    }

    /// Canonical nullifiers for constructing non-membership proofs.
    pub fn nullifiers(&self) -> &[[u8; 32]] {
        &self.spent
    }

    /// Trial-decrypt and exclude notes spent on this branch.
    pub fn recover(&self, key: &PqShieldedTestnetKey) -> Result<Vec<(u32, PqShieldedNote)>, Error> {
        key.recover_unspent(
            self.outputs.iter().map(|(i, r)| (*i, r)),
            &self.spent.iter().copied().collect(),
        )
    }
}

/// Deterministically derive a testnet ML-KEM-768 receiver key.
///
/// The feature is opt-in. Mainnet derivation is rejected until the address,
/// key path, and encrypted-note protocol have completed independent review.
impl Seed {
    /// Derive a shielded receiver for one testnet/regtest account and address index.
    pub fn pq_shielded_testnet_key(
        &self,
        network: Network,
        profile: [u8; 32],
        account: u32,
        scope: Scope,
        index: u32,
    ) -> Result<PqShieldedTestnetKey, Error> {
        if account >= 1 << 31 || index >= 1 << 31 {
            return Err(Error::Index);
        }
        let network_code = match network {
            Network::Test => 1,
            Network::Regtest => 2,
            Network::Main => return Err(Error::Derivation),
        };
        if profile == [0; 32] {
            return Err(Error::Derivation);
        }
        let input_key_material = prf(
            KEY_DOMAIN,
            &[
                &[network_code],
                &profile,
                &account.to_be_bytes(),
                &scope.number().to_be_bytes(),
                &index.to_be_bytes(),
                &self.0,
            ],
        );
        let private_key = <<MlKem768 as KemTrait>::PrivateKey as Deserializable>::from_bytes(
            input_key_material.as_slice(),
        )
        .map_err(|_| Error::Derivation)?;
        let public_key = MlKem768::sk_to_pk(&private_key);
        let spend_key_material = prf(
            SPEND_KEY_DOMAIN,
            &[
                &[network_code],
                &profile,
                &account.to_be_bytes(),
                &scope.number().to_be_bytes(),
                &index.to_be_bytes(),
                &self.0,
            ],
        );
        let mut spend_secret = Zeroizing::new([0; 32]);
        spend_secret.copy_from_slice(&spend_key_material[..32]);
        Ok(PqShieldedTestnetKey {
            network,
            profile,
            private_key,
            public_key,
            spend_secret,
        })
    }

    /// Derive the account-level outgoing-view key used to recover this wallet's sent notes.
    /// Mainnet derivation is rejected until the PQ note protocol is reviewed and activated.
    pub fn pq_shielded_testnet_outgoing_key(
        &self,
        network: Network,
        profile: [u8; 32],
        account: u32,
    ) -> Result<PqShieldedOutgoingViewKey, Error> {
        if account >= 1 << 31 {
            return Err(Error::Index);
        }
        let network_code = match network {
            Network::Test => 1,
            Network::Regtest => 2,
            Network::Main => return Err(Error::Derivation),
        };
        if profile == [0; 32] {
            return Err(Error::Derivation);
        }
        let input_key_material = prf(
            OUTGOING_KEY_DOMAIN,
            &[&[network_code], &profile, &account.to_be_bytes(), &self.0],
        );
        let private_key = <<MlKem768 as KemTrait>::PrivateKey as Deserializable>::from_bytes(
            input_key_material.as_slice(),
        )
        .map_err(|_| Error::Derivation)?;
        let public_key = MlKem768::sk_to_pk(&private_key);
        Ok(PqShieldedOutgoingViewKey {
            network,
            profile,
            private_key,
            public_key,
        })
    }
}

/// A receiver key derived from a wallet seed under the opt-in testnet feature.
/// The private ML-KEM key is zeroized when this value is dropped.
pub struct PqShieldedTestnetKey {
    network: Network,
    profile: [u8; 32],
    private_key: <MlKem768 as KemTrait>::PrivateKey,
    public_key: <MlKem768 as KemTrait>::PublicKey,
    spend_secret: Zeroizing<[u8; 32]>,
}

/// An account-level testnet ML-KEM key for sender-side note recovery.
pub struct PqShieldedOutgoingViewKey {
    network: Network,
    profile: [u8; 32],
    private_key: <MlKem768 as KemTrait>::PrivateKey,
    public_key: <MlKem768 as KemTrait>::PublicKey,
}

impl PqShieldedOutgoingViewKey {
    /// Return the network namespace used during derivation.
    pub fn network(&self) -> Network {
        self.network
    }

    /// Return the validation profile used during derivation.
    pub fn profile(&self) -> [u8; 32] {
        self.profile
    }

    /// Return the 1,184-byte ML-KEM-768 public outgoing-view key.
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.public_key.to_bytes().to_vec()
    }

    /// Encrypt one note opening to its recipient and this account's outgoing-view key.
    pub fn encrypt_output(
        &self,
        output_index: u32,
        recipient: &PqShieldedRecipient,
        amount: u64,
    ) -> Result<PqShieldedEncryptedOutput, Error> {
        if self.network != recipient.network || self.profile != recipient.profile || amount == 0 {
            return Err(Error::Derivation);
        }
        let mut rho = Zeroizing::new([0; 32]);
        getrandom::fill(&mut *rho).map_err(|_| Error::Crypto)?;
        let commitment =
            note_commitment(&self.profile, amount, &recipient.spend_key_commitment, &rho);
        let aad = note_aad(&self.profile, output_index, &commitment);
        let mut recipient_plaintext = Zeroizing::new([0; NOTE_BYTES]);
        recipient_plaintext[..8].copy_from_slice(&amount.to_be_bytes());
        recipient_plaintext[8..].copy_from_slice(&rho[..]);
        let mut outgoing_plaintext = Zeroizing::new([0; OUTGOING_NOTE_BYTES]);
        outgoing_plaintext[..8].copy_from_slice(&amount.to_be_bytes());
        outgoing_plaintext[8..40].copy_from_slice(&rho[..]);
        outgoing_plaintext[40..].copy_from_slice(&recipient.spend_key_commitment);

        let (recipient_encapsulated_key, recipient_ciphertext) =
            hpke::single_shot_seal::<ChaCha20Poly1305, KdfShake128, MlKem768>(
                &OpModeS::Base,
                &recipient.public_key,
                NOTE_INFO,
                recipient_plaintext.as_slice(),
                &aad,
            )
            .map_err(|_| Error::Crypto)?;
        let (outgoing_encapsulated_key, outgoing_ciphertext) =
            hpke::single_shot_seal::<ChaCha20Poly1305, KdfShake128, MlKem768>(
                &OpModeS::Base,
                &self.public_key,
                OUTGOING_NOTE_INFO,
                outgoing_plaintext.as_slice(),
                &aad,
            )
            .map_err(|_| Error::Crypto)?;
        Ok(PqShieldedEncryptedOutput {
            commitment,
            recipient_encapsulated_key: recipient_encapsulated_key.to_bytes().to_vec(),
            recipient_ciphertext,
            outgoing_encapsulated_key: outgoing_encapsulated_key.to_bytes().to_vec(),
            outgoing_ciphertext,
        })
    }

    /// Recover a sender-view note and verify it against the transaction commitment.
    pub fn open_outgoing_note(
        &self,
        output_index: u32,
        commitment: &[u8; 32],
        encapsulated_key: &[u8],
        ciphertext: &[u8],
    ) -> Result<PqShieldedOutgoingNote, Error> {
        let encapsulated_key =
            <<MlKem768 as KemTrait>::EncappedKey as Deserializable>::from_bytes(encapsulated_key)
                .map_err(|_| Error::Crypto)?;
        let aad = note_aad(&self.profile, output_index, commitment);
        let plaintext = Zeroizing::new(
            hpke::single_shot_open::<ChaCha20Poly1305, KdfShake128, MlKem768>(
                &OpModeR::Base,
                &self.private_key,
                &encapsulated_key,
                OUTGOING_NOTE_INFO,
                ciphertext,
                &aad,
            )
            .map_err(|_| Error::Crypto)?,
        );
        let note = decode_outgoing_note(&plaintext, self.profile)?;
        if note.commitment() != *commitment {
            return Err(Error::Crypto);
        }
        Ok(note)
    }
}

/// Validated public recipient data for the experimental testnet note format.
pub struct PqShieldedRecipient {
    network: Network,
    profile: [u8; 32],
    public_key: <MlKem768 as KemTrait>::PublicKey,
    spend_key_commitment: [u8; 32],
}

impl PqShieldedRecipient {
    /// Decode and validate a long-form recipient address for this testnet profile.
    pub fn decode(encoded: &str, network: Network, profile: [u8; 32]) -> Result<Self, Error> {
        let address_network = address_network(network)?;
        let address = monario_address::pq_shielded::PqShieldedAddress::decode(
            encoded,
            address_network,
            profile,
        )
        .map_err(|_| Error::Derivation)?;
        Self::from_parts(
            network,
            address.profile(),
            address.public_key(),
            address.spend_key_commitment(),
        )
    }

    /// Validate a recipient descriptor received from an experimental address.
    pub fn from_parts(
        network: Network,
        profile: [u8; 32],
        public_key: &[u8],
        spend_key_commitment: [u8; 32],
    ) -> Result<Self, Error> {
        if network == Network::Main || profile == [0; 32] || spend_key_commitment == [0; 32] {
            return Err(Error::Derivation);
        }
        let public_key =
            <<MlKem768 as KemTrait>::PublicKey as Deserializable>::from_bytes(public_key)
                .map_err(|_| Error::Crypto)?;
        Ok(Self {
            network,
            profile,
            public_key,
            spend_key_commitment,
        })
    }

    /// Return the public descriptor fields for address encoding.
    pub fn public_parts(&self) -> (Network, [u8; 32], Vec<u8>, [u8; 32]) {
        (
            self.network,
            self.profile,
            self.public_key.to_bytes().to_vec(),
            self.spend_key_commitment,
        )
    }
}

/// Paired recipient and sender ciphertexts committed to the same note opening.
#[derive(Clone)]
pub struct PqShieldedEncryptedOutput {
    commitment: [u8; 32],
    recipient_encapsulated_key: Vec<u8>,
    recipient_ciphertext: Vec<u8>,
    outgoing_encapsulated_key: Vec<u8>,
    outgoing_ciphertext: Vec<u8>,
}

impl PqShieldedEncryptedOutput {
    const ENCAP: usize = 1088;
    const TAG: usize = 16;
    const SIZE: usize = 1 + 32 + 2 * (Self::ENCAP + Self::TAG) + NOTE_BYTES + OUTGOING_NOTE_BYTES;

    /// Encode the experimental v1 output used by the proof transcript.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(Self::SIZE);
        bytes.push(1);
        bytes.extend_from_slice(&self.commitment);
        bytes.extend_from_slice(&self.recipient_encapsulated_key);
        bytes.extend_from_slice(&self.recipient_ciphertext);
        bytes.extend_from_slice(&self.outgoing_encapsulated_key);
        bytes.extend_from_slice(&self.outgoing_ciphertext);
        bytes
    }

    /// Decode framing only. Opening each ciphertext authenticates its contents.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != Self::SIZE || bytes[0] != 1 {
            return Err(Error::Crypto);
        }
        let (commitment, rest) = bytes[1..].split_at(32);
        let (recipient_key, rest) = rest.split_at(Self::ENCAP);
        let (recipient, rest) = rest.split_at(NOTE_BYTES + Self::TAG);
        let (outgoing_key, outgoing) = rest.split_at(Self::ENCAP);
        for key in [recipient_key, outgoing_key] {
            <<MlKem768 as KemTrait>::EncappedKey as Deserializable>::from_bytes(key)
                .map_err(|_| Error::Crypto)?;
        }
        Ok(Self {
            commitment: commitment.try_into().map_err(|_| Error::Crypto)?,
            recipient_encapsulated_key: recipient_key.to_vec(),
            recipient_ciphertext: recipient.to_vec(),
            outgoing_encapsulated_key: outgoing_key.to_vec(),
            outgoing_ciphertext: outgoing.to_vec(),
        })
    }

    /// Return the public note commitment.
    pub fn commitment(&self) -> [u8; 32] {
        self.commitment
    }

    /// Return the recipient encapsulated key and ciphertext.
    pub fn recipient_ciphertext(&self) -> (&[u8], &[u8]) {
        (&self.recipient_encapsulated_key, &self.recipient_ciphertext)
    }

    /// Return the sender outgoing-view encapsulated key and ciphertext.
    pub fn outgoing_ciphertext(&self) -> (&[u8], &[u8]) {
        (&self.outgoing_encapsulated_key, &self.outgoing_ciphertext)
    }
}

impl PqShieldedTestnetKey {
    /// Return the network namespace used during derivation.
    pub fn network(&self) -> Network {
        self.network
    }

    /// Return the validation profile used during derivation.
    pub fn profile(&self) -> [u8; 32] {
        self.profile
    }

    /// Return the 1,184-byte ML-KEM-768 public receiver key.
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.public_key.to_bytes().to_vec()
    }

    /// Return the receiver's domain-separated spend-key commitment.
    pub fn spend_key_commitment(&self) -> [u8; 32] {
        spend_key_commitment(&self.spend_secret)
    }

    /// Encode this receiver as an experimental long-form PQ shielded address.
    pub fn shielded_address(&self) -> Result<String, Error> {
        let address = monario_address::pq_shielded::PqShieldedAddress::new(
            address_network(self.network)?,
            self.profile,
            self.spend_key_commitment(),
            &self.public_key_bytes(),
        )
        .map_err(|_| Error::Derivation)?;
        Ok(address.encode())
    }

    /// Borrow the local spend preimage for a shielded transaction witness.
    pub fn spend_secret(&self) -> &[u8; 32] {
        &self.spend_secret
    }

    /// Derive the experimental spend identifier at the authenticated leaf position.
    pub fn nullifier(&self, note: &PqShieldedNote, position: u32) -> Result<[u8; 32], Error> {
        if note.profile != self.profile || note.spend_key_commitment != self.spend_key_commitment()
        {
            return Err(Error::Crypto);
        }
        Ok(nullifier::derive(
            &self.profile,
            &self.spend_secret,
            &note.commitment(),
            position,
        ))
    }

    /// Recover this receiver's unspent notes from authenticated canonical records.
    /// Supply every output in tree order (including other recipients), paired with
    /// its transaction-local index, and nullifiers from the same chain snapshot.
    pub fn recover_unspent<'a>(
        &self,
        outputs: impl IntoIterator<Item = (u32, &'a PqShieldedEncryptedOutput)>,
        spent: &std::collections::BTreeSet<[u8; 32]>,
    ) -> Result<Vec<(u32, PqShieldedNote)>, Error> {
        let mut recovered = Vec::new();
        for (position, (index, record)) in outputs.into_iter().enumerate() {
            let position = u32::try_from(position).map_err(|_| Error::Derivation)?;
            let (key, ciphertext) = record.recipient_ciphertext();
            // Trial decryption normally fails for outputs to other keys.
            let Ok(note) = self.open_note(index, &record.commitment(), key, ciphertext) else {
                continue;
            };
            if !spent.contains(&self.nullifier(&note, position)?) {
                recovered.push((position, note));
            }
        }
        Ok(recovered)
    }

    /// Decrypt one note bound to this profile, output index, and commitment.
    /// The returned note's secret fields are zeroized when it is dropped.
    pub fn open_note(
        &self,
        output_index: u32,
        commitment: &[u8; 32],
        encapsulated_key: &[u8],
        ciphertext: &[u8],
    ) -> Result<PqShieldedNote, Error> {
        let encapsulated_key =
            <<MlKem768 as KemTrait>::EncappedKey as Deserializable>::from_bytes(encapsulated_key)
                .map_err(|_| Error::Crypto)?;
        let aad = note_aad(&self.profile, output_index, commitment);
        let plaintext = Zeroizing::new(
            hpke::single_shot_open::<ChaCha20Poly1305, KdfShake128, MlKem768>(
                &OpModeR::Base,
                &self.private_key,
                &encapsulated_key,
                NOTE_INFO,
                ciphertext,
                &aad,
            )
            .map_err(|_| Error::Crypto)?,
        );
        let note = decode_note(&plaintext, self.profile, self.spend_key_commitment())?;
        if note.commitment() != *commitment {
            return Err(Error::Crypto);
        }
        Ok(note)
    }
}

fn address_network(network: Network) -> Result<monario_address::Network, Error> {
    match network {
        Network::Test => Ok(monario_address::Network::Test),
        Network::Regtest => Ok(monario_address::Network::Regtest),
        Network::Main => Err(Error::Derivation),
    }
}

/// A decrypted experimental note opening with zeroizing secret fields.
pub struct PqShieldedNote {
    profile: [u8; 32],
    amount: u64,
    spend_key_commitment: [u8; 32],
    rho: Zeroizing<[u8; 32]>,
}

impl PqShieldedNote {
    /// Return the note amount in atoms.
    pub fn amount(&self) -> u64 {
        self.amount
    }

    /// Return the note's committed spend-key identifier.
    pub fn spend_key_commitment(&self) -> [u8; 32] {
        self.spend_key_commitment
    }

    /// Borrow the note's rho for nullifier and commitment construction.
    pub fn rho(&self) -> &[u8; 32] {
        &self.rho
    }

    /// Recompute the commitment checked during decryption.
    pub fn commitment(&self) -> [u8; 32] {
        note_commitment(
            &self.profile,
            self.amount,
            &self.spend_key_commitment,
            &self.rho,
        )
    }
}

/// A note recovered through the account outgoing-view key.
pub struct PqShieldedOutgoingNote {
    profile: [u8; 32],
    amount: u64,
    spend_key_commitment: [u8; 32],
    rho: Zeroizing<[u8; 32]>,
}

impl PqShieldedOutgoingNote {
    /// Return the note amount in atoms.
    pub fn amount(&self) -> u64 {
        self.amount
    }

    /// Return the output's receiver spend-key commitment.
    pub fn spend_key_commitment(&self) -> [u8; 32] {
        self.spend_key_commitment
    }

    /// Return the output rho for commitment and transaction-history recovery.
    pub fn rho(&self) -> &[u8; 32] {
        &self.rho
    }

    /// Recompute the commitment checked during outgoing recovery.
    pub fn commitment(&self) -> [u8; 32] {
        note_commitment(
            &self.profile,
            self.amount,
            &self.spend_key_commitment,
            &self.rho,
        )
    }
}

fn note_aad(profile: &[u8; 32], output_index: u32, commitment: &[u8; 32]) -> [u8; 68] {
    let mut aad = [0; 68];
    aad[..32].copy_from_slice(profile);
    aad[32..36].copy_from_slice(&output_index.to_be_bytes());
    aad[36..].copy_from_slice(commitment);
    aad
}

fn note_commitment(
    profile: &[u8; 32],
    amount: u64,
    spend_key_commitment: &[u8; 32],
    rho: &[u8; 32],
) -> [u8; 32] {
    let mut commitment = Sha256::new();
    commitment.update(NOTE_DOMAIN);
    commitment.update(profile);
    commitment.update(amount.to_be_bytes());
    commitment.update(spend_key_commitment);
    commitment.update(rho);
    commitment.finalize().into()
}

fn spend_key_commitment(spend_secret: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(SPEND_KEY_COMMITMENT_DOMAIN);
    hash.update(spend_secret);
    hash.finalize().into()
}

fn decode_note(
    bytes: &[u8],
    profile: [u8; 32],
    spend_key_commitment: [u8; 32],
) -> Result<PqShieldedNote, Error> {
    if bytes.len() != NOTE_BYTES {
        return Err(Error::Crypto);
    }
    let amount = u64::from_be_bytes(bytes[..8].try_into().map_err(|_| Error::Crypto)?);
    let rho = Zeroizing::new(bytes[8..40].try_into().map_err(|_| Error::Crypto)?);
    Ok(PqShieldedNote {
        profile,
        amount,
        spend_key_commitment,
        rho,
    })
}

fn decode_outgoing_note(bytes: &[u8], profile: [u8; 32]) -> Result<PqShieldedOutgoingNote, Error> {
    if bytes.len() != OUTGOING_NOTE_BYTES {
        return Err(Error::Crypto);
    }
    let amount = u64::from_be_bytes(bytes[..8].try_into().map_err(|_| Error::Crypto)?);
    let rho = Zeroizing::new(bytes[8..40].try_into().map_err(|_| Error::Crypto)?);
    let spend_key_commitment = bytes[40..72].try_into().map_err(|_| Error::Crypto)?;
    Ok(PqShieldedOutgoingNote {
        profile,
        amount,
        spend_key_commitment,
        rho,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpke::{OpModeS, aead::ChaCha20Poly1305, kdf::KdfShake128, kem::MlKem768};

    fn seal_note(
        key: &PqShieldedTestnetKey,
        output_index: u32,
        commitment: &[u8; 32],
        plaintext: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        let public = <<MlKem768 as KemTrait>::PublicKey as Deserializable>::from_bytes(
            &key.public_key_bytes(),
        )
        .unwrap();
        let (encapsulated_key, ciphertext) =
            hpke::single_shot_seal::<ChaCha20Poly1305, KdfShake128, MlKem768>(
                &OpModeS::Base,
                &public,
                NOTE_INFO,
                plaintext,
                &note_aad(&key.profile, output_index, commitment),
            )
            .unwrap();
        (encapsulated_key.to_bytes().to_vec(), ciphertext)
    }

    #[test]
    fn derivation_is_stable_scoped_and_rejects_mainnet() {
        let seed = Seed::from_bytes(&[0x42; 32]).unwrap();
        let profile = [0x51; 32];
        let key = seed
            .pq_shielded_testnet_key(Network::Test, profile, 3, Scope::External, 7)
            .unwrap();
        let repeated = seed
            .pq_shielded_testnet_key(Network::Test, profile, 3, Scope::External, 7)
            .unwrap();
        let internal = seed
            .pq_shielded_testnet_key(Network::Test, profile, 3, Scope::Internal, 7)
            .unwrap();
        let other_account = seed
            .pq_shielded_testnet_key(Network::Test, profile, 4, Scope::External, 7)
            .unwrap();
        let other_network = seed
            .pq_shielded_testnet_key(Network::Regtest, profile, 3, Scope::External, 7)
            .unwrap();
        assert_eq!(key.public_key_bytes().len(), 1184);
        assert_eq!(key.public_key_bytes(), repeated.public_key_bytes());
        assert_ne!(key.public_key_bytes(), internal.public_key_bytes());
        assert_ne!(key.public_key_bytes(), other_account.public_key_bytes());
        assert_ne!(key.public_key_bytes(), other_network.public_key_bytes());
        assert_eq!(key.network(), Network::Test);
        assert_eq!(key.profile(), profile);
        assert!(matches!(
            seed.pq_shielded_testnet_key(Network::Main, profile, 3, Scope::External, 7),
            Err(Error::Derivation)
        ));
        assert!(matches!(
            seed.pq_shielded_testnet_key(Network::Test, [0; 32], 3, Scope::External, 7),
            Err(Error::Derivation)
        ));
        assert!(matches!(
            seed.pq_shielded_testnet_key(Network::Test, profile, 1 << 31, Scope::External, 7),
            Err(Error::Index)
        ));
    }

    #[test]
    fn opens_only_the_right_profile_index_key_and_note_commitment() {
        let seed = Seed::from_bytes(&[0x42; 32]).unwrap();
        let profile = [0x51; 32];
        let key = seed
            .pq_shielded_testnet_key(Network::Test, profile, 3, Scope::External, 7)
            .unwrap();
        let amount = 42;
        let rho = [0x65; 32];
        let spend_key_commitment = key.spend_key_commitment();
        let commitment = note_commitment(&profile, amount, &spend_key_commitment, &rho);
        assert_ne!(
            commitment,
            note_commitment(&[0x52; 32], amount, &spend_key_commitment, &rho)
        );
        let mut plaintext = Zeroizing::new([0; NOTE_BYTES]);
        plaintext[..8].copy_from_slice(&amount.to_be_bytes());
        plaintext[8..].copy_from_slice(&rho);
        let (encapsulated_key, ciphertext) = seal_note(&key, 9, &commitment, plaintext.as_slice());

        let note = key
            .open_note(9, &commitment, &encapsulated_key, &ciphertext)
            .unwrap();
        assert_eq!(note.amount(), amount);
        assert_eq!(note.spend_key_commitment(), spend_key_commitment);
        assert_eq!(key.spend_key_commitment(), spend_key_commitment);
        assert_eq!(note.rho(), &rho);
        assert_eq!(note.commitment(), commitment);
        assert!(matches!(
            key.open_note(10, &commitment, &encapsulated_key, &ciphertext),
            Err(Error::Crypto)
        ));

        let other_key = seed
            .pq_shielded_testnet_key(Network::Test, profile, 3, Scope::External, 8)
            .unwrap();
        assert!(matches!(
            other_key.open_note(9, &commitment, &encapsulated_key, &ciphertext),
            Err(Error::Crypto)
        ));

        let other_account_key = seed
            .pq_shielded_testnet_key(Network::Test, profile, 4, Scope::External, 7)
            .unwrap();
        assert!(matches!(
            other_account_key.open_note(9, &commitment, &encapsulated_key, &ciphertext),
            Err(Error::Crypto)
        ));

        let other_network_key = seed
            .pq_shielded_testnet_key(Network::Regtest, profile, 3, Scope::External, 7)
            .unwrap();
        assert!(matches!(
            other_network_key.open_note(9, &commitment, &encapsulated_key, &ciphertext),
            Err(Error::Crypto)
        ));

        let other_profile_key = seed
            .pq_shielded_testnet_key(Network::Test, [0x52; 32], 3, Scope::External, 7)
            .unwrap();
        assert!(matches!(
            other_profile_key.open_note(9, &commitment, &encapsulated_key, &ciphertext),
            Err(Error::Crypto)
        ));

        let mismatched_commitment = [0x77; 32];
        let (encapsulated_key, ciphertext) =
            seal_note(&key, 9, &mismatched_commitment, plaintext.as_slice());
        assert!(matches!(
            key.open_note(9, &mismatched_commitment, &encapsulated_key, &ciphertext),
            Err(Error::Crypto)
        ));
    }

    #[cfg(feature = "pq-testnet")]
    #[test]
    fn deposit_rejects_reused_public_change_before_proving() {
        let profile = [9; 32];
        let seed = Seed::from_bytes(&[1; 32]).unwrap();
        let key = seed
            .pq_testnet_key(Network::Test, profile, 0, Scope::External, 0)
            .unwrap();
        let sender = seed
            .pq_shielded_testnet_outgoing_key(Network::Test, profile, 0)
            .unwrap();
        let address = seed
            .pq_shielded_testnet_key(Network::Test, profile, 0, Scope::External, 0)
            .unwrap()
            .shielded_address()
            .unwrap();
        let recipient = PqShieldedRecipient::decode(&address, Network::Test, profile).unwrap();
        let funding = DepositFunding {
            key: &key,
            change: &key,
            transaction: [1; 32],
            index: 0,
            value: 100,
            fee: 1,
            expiry: 10,
        };
        assert!(
            PoolHistory::default()
                .deposit(funding, &sender, &recipient, 42, |_| panic!(
                    "must not prove"
                ))
                .is_err()
        );
    }

    #[test]
    fn pool_rejects_incomplete_records_without_changing_tip() {
        let mut history = PoolHistory::default();
        for tag in [b"MPD4", b"MPS4", b"MPE5"] {
            let mut truncated = [0; 124];
            truncated[..4].copy_from_slice(tag);
            assert!(history.apply_verified(&truncated).is_err());
        }
        assert_eq!(history.tip(), [0; 32]);
        assert!(history.nullifiers().is_empty());
    }

    #[test]
    fn applying_verified_delta_matches_independent_extraction() {
        let profile = [0x51; 32];
        let seed = Seed::from_bytes(&[0x42; 32]).unwrap();
        let key = seed
            .pq_shielded_testnet_key(Network::Test, profile, 3, Scope::External, 7)
            .unwrap();
        let recipient = PqShieldedRecipient::decode(
            &key.shielded_address().unwrap(),
            Network::Test,
            profile,
        )
        .unwrap();
        let sender = seed
            .pq_shielded_testnet_outgoing_key(Network::Test, profile, 3)
            .unwrap();
        let output = sender.encrypt_output(0, &recipient, 42).unwrap();
        let mut tx = [b"MPD4".as_slice(), &[0; 32], &output.encode()].concat();
        tx.extend(1_u32.to_be_bytes());
        tx.push(0);
        tx.extend(b"MPST");
        tx.extend(b"verified transaction suffix");

        let expected = PoolHistory::verified_delta(&tx).unwrap();
        let mut history = PoolHistory::default();
        let actual = history.apply_verified_delta(&tx).unwrap();
        assert_eq!(actual.0, expected.0);
        assert_eq!(actual.1.len(), expected.1.len());
        assert_eq!(actual.1[0].0, expected.1[0].0);
        assert_eq!(actual.1[0].1.encode(), expected.1[0].1.encode());
        assert_eq!(history.output_count(), 1);

        let cached = history.encode_cache().unwrap();
        let restored = PoolHistory::decode_cache(&cached).unwrap();
        assert_eq!(restored.tip(), history.tip());
        assert_eq!(restored.output_count(), history.output_count());
        assert_eq!(restored.nullifiers(), history.nullifiers());
        assert!(PoolHistory::decode_cache(&cached[..cached.len() - 1]).is_err());
        let mut trailing = cached;
        trailing.push(0);
        assert!(PoolHistory::decode_cache(&trailing).is_err());

        let mut inflated_output_count = b"MONPQPH1".to_vec();
        inflated_output_count.extend([0; 32]);
        inflated_output_count.extend(u32::MAX.to_le_bytes());
        assert!(PoolHistory::decode_cache(&inflated_output_count).is_err());

        let mut inflated_spent_count = b"MONPQPH1".to_vec();
        inflated_spent_count.extend([0; 32]);
        inflated_spent_count.extend(0_u32.to_le_bytes());
        inflated_spent_count.extend(u32::MAX.to_le_bytes());
        assert!(PoolHistory::decode_cache(&inflated_spent_count).is_err());
    }

    #[test]
    fn recovery_uses_global_positions_and_only_canonical_spends() {
        let profile = [0x51; 32];
        let derive = |index| {
            Seed::from_bytes(&[0x42; 32])
                .unwrap()
                .pq_shielded_testnet_key(Network::Test, profile, 3, Scope::External, index)
                .unwrap()
        };
        let sender = Seed::from_bytes(&[0x21; 32])
            .unwrap()
            .pq_shielded_testnet_outgoing_key(Network::Test, profile, 0)
            .unwrap();
        let encrypt = |index| {
            let address = derive(index).shielded_address().unwrap();
            let recipient = PqShieldedRecipient::decode(&address, Network::Test, profile).unwrap();
            sender.encrypt_output(0, &recipient, 42).unwrap()
        };
        let unrelated = encrypt(1);
        let mine = encrypt(0);
        let records = [(0, &unrelated), (0, &mine)];
        let restored = derive(0);
        let notes = restored
            .recover_unspent(records, &Default::default())
            .unwrap();
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].0, 1);
        let nf = restored.nullifier(&notes[0].1, 1).unwrap();
        assert!(
            derive(0)
                .recover_unspent(records, &[nf].into())
                .unwrap()
                .is_empty()
        );
        let rollback = derive(0)
            .recover_unspent(records, &Default::default())
            .unwrap();
        assert_eq!(rollback[0].1.commitment(), mine.commitment());
    }

    #[test]
    fn outgoing_key_recovers_sender_note_and_rejects_wrong_context_or_commitment() {
        let seed = Seed::from_bytes(&[0x42; 32]).unwrap();
        let profile = [0x51; 32];
        let receiver = seed
            .pq_shielded_testnet_key(Network::Test, profile, 3, Scope::External, 7)
            .unwrap();
        let outgoing = seed
            .pq_shielded_testnet_outgoing_key(Network::Test, profile, 3)
            .unwrap();
        let repeated = seed
            .pq_shielded_testnet_outgoing_key(Network::Test, profile, 3)
            .unwrap();
        assert_eq!(outgoing.public_key_bytes(), repeated.public_key_bytes());
        assert_ne!(outgoing.public_key_bytes(), receiver.public_key_bytes());
        assert_eq!(outgoing.network(), Network::Test);
        assert_eq!(outgoing.profile(), profile);
        assert!(matches!(
            seed.pq_shielded_testnet_outgoing_key(Network::Main, profile, 3),
            Err(Error::Derivation)
        ));

        let amount = 987;
        let address = receiver.shielded_address().unwrap();
        assert!(address.len() > 90);
        let recipient = PqShieldedRecipient::decode(&address, Network::Test, profile).unwrap();
        assert!(matches!(
            PqShieldedRecipient::decode(&address, Network::Regtest, profile),
            Err(Error::Derivation)
        ));
        assert!(matches!(
            PqShieldedRecipient::decode(&address, Network::Test, [0x52; 32]),
            Err(Error::Derivation)
        ));
        assert!(matches!(
            outgoing.encrypt_output(9, &recipient, 0),
            Err(Error::Derivation)
        ));
        let encrypted = outgoing.encrypt_output(9, &recipient, amount).unwrap();
        let second_encrypted = outgoing.encrypt_output(9, &recipient, amount).unwrap();
        assert_ne!(encrypted.commitment(), second_encrypted.commitment());
        let bytes = encrypted.encode();
        assert_eq!(bytes.len(), 2353);
        assert!(PqShieldedEncryptedOutput::decode(&bytes[..2352]).is_err());
        let mut malformed = bytes.clone();
        malformed[0] = 2;
        assert!(PqShieldedEncryptedOutput::decode(&malformed).is_err());
        let encrypted = PqShieldedEncryptedOutput::decode(&bytes).unwrap();
        assert_eq!(encrypted.encode(), bytes);
        let commitment = encrypted.commitment();
        let (recipient_encapsulated_key, recipient_ciphertext) = encrypted.recipient_ciphertext();
        let (outgoing_encapsulated_key, outgoing_ciphertext) = encrypted.outgoing_ciphertext();

        let received = receiver
            .open_note(
                9,
                &commitment,
                recipient_encapsulated_key,
                recipient_ciphertext,
            )
            .unwrap();
        let sent = outgoing
            .open_outgoing_note(
                9,
                &commitment,
                outgoing_encapsulated_key,
                outgoing_ciphertext,
            )
            .unwrap();
        let nf = receiver.nullifier(&received, 1).unwrap();
        assert_eq!(nf, receiver.nullifier(&received, 1).unwrap());
        assert_ne!(nf, receiver.nullifier(&received, 0x80000001).unwrap());
        let other = seed
            .pq_shielded_testnet_key(Network::Test, profile, 3, Scope::External, 8)
            .unwrap();
        assert!(other.nullifier(&received, 1).is_err());
        assert_eq!(received.amount(), amount);
        assert_eq!(sent.amount(), amount);
        assert_eq!(received.rho(), sent.rho());
        assert_eq!(received.spend_key_commitment(), sent.spend_key_commitment());
        assert_eq!(received.commitment(), commitment);
        assert_eq!(sent.commitment(), commitment);
        assert!(matches!(
            outgoing.open_outgoing_note(
                10,
                &commitment,
                outgoing_encapsulated_key,
                outgoing_ciphertext
            ),
            Err(Error::Crypto)
        ));
        let mismatched_recipient = PqShieldedRecipient::from_parts(
            Network::Regtest,
            profile,
            &receiver.public_key_bytes(),
            receiver.spend_key_commitment(),
        )
        .unwrap();
        assert!(matches!(
            outgoing.encrypt_output(9, &mismatched_recipient, amount),
            Err(Error::Derivation)
        ));
        let wrong_profile_recipient = PqShieldedRecipient::from_parts(
            Network::Test,
            [0x52; 32],
            &receiver.public_key_bytes(),
            receiver.spend_key_commitment(),
        )
        .unwrap();
        assert!(matches!(
            outgoing.encrypt_output(9, &wrong_profile_recipient, amount),
            Err(Error::Derivation)
        ));
    }
}
