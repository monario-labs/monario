#![forbid(unsafe_code)]

pub mod transport;
pub mod wallet_keys;

/// Experimental transparent-spend authorization using ML-DSA-65.
///
/// This module is deliberately isolated from Monario consensus and wallets.
/// Its encoding is a research vector, not an address, transaction format, or
/// production key-derivation scheme.
pub mod transaction_auth {
    use ml_dsa::{
        EncodedSignature, ExpandedSigningKey, MlDsa65, Signature, SignatureEncoding, Verifier,
        signature::RandomizedSigner,
    };
    use sha2::{Digest, Sha256};

    /// One canonical transparent output in the isolated spend prototype.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Output {
        /// Domain-separated hash of the receiver's ML-DSA-65 public key.
        pub key_commitment: [u8; 32],
        /// Value in the prototype's smallest denomination.
        pub value_atoms: u64,
    }

    /// Bounded, canonical effects signed by every input authorization.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct TransactionEffects {
        outputs: Vec<Output>,
        fee_atoms: u64,
        expiry_height: u64,
    }

    impl TransactionEffects {
        const MAGIC: &'static [u8; 4] = b"MPTE";
        const VERSION: u8 = 1;
        const DOMAIN: &'static [u8] = b"Monario/PQ-transparent-effects/v1\0";
        pub const MAX_OUTPUTS: usize = 256;
        const HEADER_BYTES: usize = 4 + 1 + 2 + 8 + 8;

        /// Construct effects after enforcing the prototype's fixed limits.
        pub fn new(
            outputs: Vec<Output>,
            fee_atoms: u64,
            expiry_height: u64,
        ) -> Result<Self, Error> {
            if outputs.is_empty()
                || outputs.len() > Self::MAX_OUTPUTS
                || expiry_height == 0
                || outputs
                    .iter()
                    .any(|output| output.key_commitment == [0; 32] || output.value_atoms == 0)
                || outputs
                    .iter()
                    .try_fold(0_u64, |sum, output| sum.checked_add(output.value_atoms))
                    .is_none()
            {
                return Err(Error::Encoding);
            }
            Ok(Self {
                outputs,
                fee_atoms,
                expiry_height,
            })
        }

        /// Return the canonical, bounded v1 effects encoding.
        pub fn encode(&self) -> Result<Vec<u8>, Error> {
            if self.outputs.is_empty()
                || self.outputs.len() > Self::MAX_OUTPUTS
                || self.expiry_height == 0
                || self
                    .outputs
                    .iter()
                    .any(|output| output.key_commitment == [0; 32] || output.value_atoms == 0)
                || self
                    .outputs
                    .iter()
                    .try_fold(0_u64, |sum, output| sum.checked_add(output.value_atoms))
                    .is_none()
            {
                return Err(Error::Encoding);
            }
            let output_count = u16::try_from(self.outputs.len()).map_err(|_| Error::Encoding)?;
            let mut bytes = Vec::with_capacity(Self::HEADER_BYTES + self.outputs.len() * 40);
            bytes.extend_from_slice(Self::MAGIC);
            bytes.push(Self::VERSION);
            bytes.extend_from_slice(&output_count.to_le_bytes());
            for output in &self.outputs {
                bytes.extend_from_slice(&output.key_commitment);
                bytes.extend_from_slice(&output.value_atoms.to_le_bytes());
            }
            bytes.extend_from_slice(&self.fee_atoms.to_le_bytes());
            bytes.extend_from_slice(&self.expiry_height.to_le_bytes());
            Ok(bytes)
        }

        /// Parse exact canonical bytes; reject extra bytes and noncanonical lengths.
        pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
            if bytes.len() < Self::HEADER_BYTES
                || bytes.len() > Self::HEADER_BYTES + Self::MAX_OUTPUTS * 40
                || &bytes[..4] != Self::MAGIC
                || bytes[4] != Self::VERSION
            {
                return Err(Error::Encoding);
            }
            let output_count =
                u16::from_le_bytes(bytes[5..7].try_into().map_err(|_| Error::Encoding)?) as usize;
            if output_count == 0
                || output_count > Self::MAX_OUTPUTS
                || bytes.len() != Self::HEADER_BYTES + output_count * 40
            {
                return Err(Error::Encoding);
            }
            let mut outputs = Vec::with_capacity(output_count);
            let mut cursor = 7;
            for _ in 0..output_count {
                let key_commitment = bytes[cursor..cursor + 32]
                    .try_into()
                    .map_err(|_| Error::Encoding)?;
                let value_atoms = u64::from_le_bytes(
                    bytes[cursor + 32..cursor + 40]
                        .try_into()
                        .map_err(|_| Error::Encoding)?,
                );
                outputs.push(Output {
                    key_commitment,
                    value_atoms,
                });
                cursor += 40;
            }
            let fee_atoms = u64::from_le_bytes(
                bytes[cursor..cursor + 8]
                    .try_into()
                    .map_err(|_| Error::Encoding)?,
            );
            let expiry_height = u64::from_le_bytes(
                bytes[cursor + 8..cursor + 16]
                    .try_into()
                    .map_err(|_| Error::Encoding)?,
            );
            Self::new(outputs, fee_atoms, expiry_height)
        }

        /// Hash canonical effects with a dedicated domain separator.
        pub fn digest(&self) -> Result<[u8; 32], Error> {
            let encoded = self.encode()?;
            let mut digest = Sha256::new();
            digest.update(Self::DOMAIN);
            digest.update(encoded);
            Ok(digest.finalize().into())
        }
    }

    /// Canonically encoded spend authorization, bound to one testnet profile.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Authorization {
        profile: [u8; 32],
        previous_transaction: [u8; 32],
        previous_index: u32,
        effects_digest: [u8; 32],
        public_key: Vec<u8>,
        signature: Vec<u8>,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Error {
        Encoding,
        Signature,
        MissingInput,
        DuplicateInput,
        ValueMismatch,
        Expired,
    }

    /// An input reference plus its PQ spend authorization. The value and lock
    /// are always loaded from the caller's validated UTXO view, never the tx.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct SpendInput {
        pub previous_transaction: [u8; 32],
        pub previous_index: u32,
        pub authorization: Authorization,
    }

    /// Minimal UTXO data needed to validate one prototype transparent spend.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct LockedOutput {
        pub key_commitment: [u8; 32],
        pub value_atoms: u64,
    }

    /// Bounded transaction envelope for testing UTXO lookup, input uniqueness,
    /// authorization, expiry, and value conservation together.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct SpendTransaction {
        inputs: Vec<SpendInput>,
        effects: TransactionEffects,
    }

    impl SpendTransaction {
        pub const MAX_INPUTS: usize = 128;
        const MAGIC: &'static [u8; 4] = b"MPST";
        const VERSION: u8 = 1;
        const DOMAIN: &'static [u8] = b"Monario/PQ-transparent-txid/v1\0";
        const HEADER_BYTES: usize = 4 + 1 + 2 + 4;
        const INPUT_BYTES: usize = 32 + 4 + 5_370;

        pub fn new(inputs: Vec<SpendInput>, effects: TransactionEffects) -> Result<Self, Error> {
            if inputs.is_empty()
                || inputs.len() > Self::MAX_INPUTS
                || inputs
                    .iter()
                    .any(|input| input.previous_transaction == [0; 32])
            {
                return Err(Error::Encoding);
            }
            Ok(Self { inputs, effects })
        }

        /// Encode the prototype's canonical transaction envelope.
        pub fn encode(&self) -> Result<Vec<u8>, Error> {
            let effects = self.effects.encode()?;
            let effects_len = u32::try_from(effects.len()).map_err(|_| Error::Encoding)?;
            let capacity = Self::HEADER_BYTES
                .checked_add(
                    self.inputs
                        .len()
                        .checked_mul(Self::INPUT_BYTES)
                        .ok_or(Error::Encoding)?,
                )
                .and_then(|size| size.checked_add(effects.len()))
                .ok_or(Error::Encoding)?;
            let mut bytes = Vec::with_capacity(capacity);
            bytes.extend_from_slice(Self::MAGIC);
            bytes.push(Self::VERSION);
            bytes.extend_from_slice(
                &u16::try_from(self.inputs.len())
                    .map_err(|_| Error::Encoding)?
                    .to_le_bytes(),
            );
            bytes.extend_from_slice(&effects_len.to_le_bytes());
            for input in &self.inputs {
                let authorization = input.authorization.encode()?;
                if input.authorization.previous_transaction != input.previous_transaction
                    || input.authorization.previous_index != input.previous_index
                    || authorization.len() != 5_370
                {
                    return Err(Error::Encoding);
                }
                bytes.extend_from_slice(&input.previous_transaction);
                bytes.extend_from_slice(&input.previous_index.to_le_bytes());
                bytes.extend_from_slice(&authorization);
            }
            bytes.extend_from_slice(&effects);
            Ok(bytes)
        }

        /// Decode exactly one canonical prototype transaction. Lengths are
        /// checked before allocation; redundant authorization outpoints must match.
        pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
            if bytes.len() < Self::HEADER_BYTES
                || bytes.len()
                    > Self::HEADER_BYTES
                        + Self::MAX_INPUTS * Self::INPUT_BYTES
                        + TransactionEffects::HEADER_BYTES
                        + TransactionEffects::MAX_OUTPUTS * 40
                || &bytes[..4] != Self::MAGIC
                || bytes[4] != Self::VERSION
            {
                return Err(Error::Encoding);
            }
            let input_count =
                u16::from_le_bytes(bytes[5..7].try_into().map_err(|_| Error::Encoding)?) as usize;
            let effects_len =
                u32::from_le_bytes(bytes[7..11].try_into().map_err(|_| Error::Encoding)?) as usize;
            if input_count == 0 || input_count > Self::MAX_INPUTS {
                return Err(Error::Encoding);
            }
            let inputs_len = input_count
                .checked_mul(Self::INPUT_BYTES)
                .ok_or(Error::Encoding)?;
            let effects_start = Self::HEADER_BYTES
                .checked_add(inputs_len)
                .ok_or(Error::Encoding)?;
            let expected_len = effects_start
                .checked_add(effects_len)
                .ok_or(Error::Encoding)?;
            if expected_len != bytes.len() {
                return Err(Error::Encoding);
            }
            let mut inputs = Vec::with_capacity(input_count);
            let mut cursor = Self::HEADER_BYTES;
            for _ in 0..input_count {
                let previous_transaction = bytes[cursor..cursor + 32]
                    .try_into()
                    .map_err(|_| Error::Encoding)?;
                let previous_index = u32::from_le_bytes(
                    bytes[cursor + 32..cursor + 36]
                        .try_into()
                        .map_err(|_| Error::Encoding)?,
                );
                cursor += 36;
                let authorization = Authorization::decode(&bytes[cursor..cursor + 5_370])?;
                if authorization.previous_transaction != previous_transaction
                    || authorization.previous_index != previous_index
                {
                    return Err(Error::Encoding);
                }
                inputs.push(SpendInput {
                    previous_transaction,
                    previous_index,
                    authorization,
                });
                cursor += 5_370;
            }
            let effects = TransactionEffects::decode(&bytes[effects_start..])?;
            Self::new(inputs, effects)
        }

        /// Identifier for this prototype's exact canonical signed bytes.
        pub fn id(&self) -> Result<[u8; 32], Error> {
            let bytes = self.encode()?;
            let mut digest = Sha256::new();
            digest.update(Self::DOMAIN);
            digest.update(bytes);
            Ok(digest.finalize().into())
        }

        /// Validate using trusted chain UTXOs. The supplied height must be the
        /// next block's consensus height, not a wallet-provided value.
        pub fn validate(
            &self,
            profile: [u8; 32],
            next_height: u64,
            mut lookup: impl FnMut([u8; 32], u32) -> Option<LockedOutput>,
        ) -> Result<(), Error> {
            if self.effects.expiry_height <= next_height {
                return Err(Error::Expired);
            }
            let mut input_value = 0_u64;
            for (index, input) in self.inputs.iter().enumerate() {
                if self.inputs[..index].iter().any(|previous| {
                    previous.previous_transaction == input.previous_transaction
                        && previous.previous_index == input.previous_index
                }) {
                    return Err(Error::DuplicateInput);
                }
                let previous = lookup(input.previous_transaction, input.previous_index)
                    .ok_or(Error::MissingInput)?;
                input.authorization.verify(
                    profile,
                    previous.key_commitment,
                    input.previous_transaction,
                    input.previous_index,
                    &self.effects,
                )?;
                input_value = input_value
                    .checked_add(previous.value_atoms)
                    .ok_or(Error::ValueMismatch)?;
            }
            let output_value = self
                .effects
                .outputs
                .iter()
                .try_fold(self.effects.fee_atoms, |sum, output| {
                    sum.checked_add(output.value_atoms)
                })
                .ok_or(Error::ValueMismatch)?;
            if input_value != output_value {
                return Err(Error::ValueMismatch);
            }
            Ok(())
        }

        fn frame_length(bytes: &[u8]) -> Result<usize, Error> {
            if bytes.len() < Self::HEADER_BYTES
                || &bytes[..4] != Self::MAGIC
                || bytes[4] != Self::VERSION
            {
                return Err(Error::Encoding);
            }
            let input_count =
                u16::from_le_bytes(bytes[5..7].try_into().map_err(|_| Error::Encoding)?) as usize;
            let effects_len =
                u32::from_le_bytes(bytes[7..11].try_into().map_err(|_| Error::Encoding)?) as usize;
            if input_count == 0 || input_count > Self::MAX_INPUTS {
                return Err(Error::Encoding);
            }
            let inputs_len = input_count
                .checked_mul(Self::INPUT_BYTES)
                .ok_or(Error::Encoding)?;
            let effects_start = Self::HEADER_BYTES
                .checked_add(inputs_len)
                .ok_or(Error::Encoding)?;
            let total_len = effects_start
                .checked_add(effects_len)
                .ok_or(Error::Encoding)?;
            let maximum = Self::HEADER_BYTES
                .checked_add(Self::MAX_INPUTS * Self::INPUT_BYTES)
                .and_then(|n| n.checked_add(TransactionEffects::HEADER_BYTES))
                .and_then(|n| n.checked_add(TransactionEffects::MAX_OUTPUTS * 40))
                .ok_or(Error::Encoding)?;
            if total_len > maximum || bytes.len() < total_len {
                return Err(Error::Encoding);
            }

            for input_index in 0..input_count {
                let start = Self::HEADER_BYTES + input_index * Self::INPUT_BYTES + 36;
                let auth = &bytes[start..start + 5_370];
                if &auth[..4] != Authorization::MAGIC
                    || auth[4] != Authorization::VERSION
                    || u16::from_le_bytes(auth[105..107].try_into().map_err(|_| Error::Encoding)?)
                        as usize
                        != 1_952
                    || u16::from_le_bytes(auth[107..109].try_into().map_err(|_| Error::Encoding)?)
                        as usize
                        != 3_309
                {
                    return Err(Error::Encoding);
                }
            }

            let effects = &bytes[effects_start..total_len];
            if effects.len() < TransactionEffects::HEADER_BYTES
                || &effects[..4] != TransactionEffects::MAGIC
                || effects[4] != TransactionEffects::VERSION
            {
                return Err(Error::Encoding);
            }
            let output_count =
                u16::from_le_bytes(effects[5..7].try_into().map_err(|_| Error::Encoding)?) as usize;
            if output_count == 0
                || output_count > TransactionEffects::MAX_OUTPUTS
                || effects.len() != TransactionEffects::HEADER_BYTES + output_count * 40
            {
                return Err(Error::Encoding);
            }
            Ok(total_len)
        }
    }

    const PQ_OUTPUT_LOCK: &[u8; 4] = b"MPQO";

    fn output_lock(commitment: [u8; 32]) -> Vec<u8> {
        [PQ_OUTPUT_LOCK.as_slice(), commitment.as_slice()].concat()
    }

    fn output_key_commitment(script: &[u8]) -> Option<[u8; 32]> {
        if script.len() != 36 || &script[..4] != PQ_OUTPUT_LOCK {
            return None;
        }
        script[4..].try_into().ok()
    }

    /// Adapts this prototype envelope to Monario's real chain verifier contract.
    /// This is testnet research code: it accepts only MPST spends, has no coinbase
    /// encoding, and is not wired into the shipped node.
    pub struct TestnetVerifier {
        profile: [u8; 32],
    }

    const PQ_COINBASE_MAGIC: &[u8; 4] = b"MPQC";
    const PQ_COINBASE_VERSION: u8 = 1;
    const PQ_COINBASE_BYTES: usize = 4 + 1 + 8 + 8 + 32;

    /// Encode a prototype coinbase paying a committed ML-DSA key. Chain rules
    /// still enforce the block height and maximum miner reward.
    pub fn encode_coinbase(
        height: u64,
        value_atoms: u64,
        key_commitment: [u8; 32],
    ) -> Result<Vec<u8>, Error> {
        if height == 0 || value_atoms == 0 || key_commitment == [0; 32] {
            return Err(Error::Encoding);
        }
        let mut bytes = Vec::with_capacity(PQ_COINBASE_BYTES);
        bytes.extend_from_slice(PQ_COINBASE_MAGIC);
        bytes.push(PQ_COINBASE_VERSION);
        bytes.extend_from_slice(&height.to_le_bytes());
        bytes.extend_from_slice(&value_atoms.to_le_bytes());
        bytes.extend_from_slice(&key_commitment);
        Ok(bytes)
    }

    impl TestnetVerifier {
        pub fn new(
            profile: [u8; 32],
        ) -> Result<Self, monario_chain::transactions::TransactionError> {
            if profile == [0; 32] {
                return Err(monario_chain::transactions::TransactionError::Invalid);
            }
            Ok(Self { profile })
        }
    }

    fn chain_hash(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(domain);
        for part in parts {
            digest.update(part);
        }
        digest.finalize().into()
    }

    impl monario_chain::transactions::TransactionVerifier for TestnetVerifier {
        fn consensus_id(&self) -> [u8; 32] {
            chain_hash(b"Monario/PQ-testnet-transparent-consensus/v1\0", &[])
        }

        fn transaction_length(
            &self,
            bytes: &[u8],
        ) -> Result<usize, monario_chain::transactions::TransactionError> {
            if bytes.starts_with(PQ_COINBASE_MAGIC) {
                if bytes.len() < PQ_COINBASE_BYTES || bytes.get(4) != Some(&PQ_COINBASE_VERSION) {
                    return Err(monario_chain::transactions::TransactionError::Invalid);
                }
                return Ok(PQ_COINBASE_BYTES);
            }
            SpendTransaction::frame_length(bytes)
                .map_err(|_| monario_chain::transactions::TransactionError::Invalid)
        }

        fn transaction_references(
            &self,
            bytes: &[u8],
        ) -> Result<
            Vec<monario_chain::ledger::OutPoint>,
            monario_chain::transactions::TransactionError,
        > {
            if bytes.starts_with(PQ_COINBASE_MAGIC) {
                self.transaction_length(bytes)?;
                return Ok(Vec::new());
            }
            SpendTransaction::decode(bytes)
                .map(|transaction| {
                    transaction
                        .inputs
                        .iter()
                        .map(|input| monario_chain::ledger::OutPoint {
                            transaction: input.previous_transaction,
                            index: input.previous_index,
                        })
                        .collect()
                })
                .map_err(|_| monario_chain::transactions::TransactionError::Invalid)
        }

        fn verify(
            &self,
            bytes: &[u8],
            context: monario_chain::transactions::TransactionContext<'_>,
        ) -> Result<
            monario_chain::transactions::VerifiedTransaction,
            monario_chain::transactions::TransactionError,
        > {
            use monario_chain::{
                ledger::OutPoint,
                transactions::{
                    Output as ChainOutput, TransactionError as ChainError, VerifiedTransaction,
                },
            };
            use monario_monetary::Amount;

            if bytes.starts_with(PQ_COINBASE_MAGIC) {
                if bytes.len() != PQ_COINBASE_BYTES || bytes.get(4) != Some(&PQ_COINBASE_VERSION) {
                    return Err(ChainError::Invalid);
                }
                let height =
                    u64::from_le_bytes(bytes[5..13].try_into().map_err(|_| ChainError::Invalid)?);
                let value_atoms =
                    u64::from_le_bytes(bytes[13..21].try_into().map_err(|_| ChainError::Invalid)?);
                let key_commitment: [u8; 32] =
                    bytes[21..53].try_into().map_err(|_| ChainError::Invalid)?;
                if height == 0 || height != context.height || key_commitment == [0; 32] {
                    return Err(ChainError::Invalid);
                }
                let value = Amount::from_atoms(value_atoms).map_err(|_| ChainError::Invalid)?;
                return Ok(VerifiedTransaction {
                    id: chain_hash(
                        b"Monario/PQ-testnet-coinbase-id/v1\0",
                        &[&self.profile, bytes],
                    ),
                    authorization_digest: chain_hash(
                        b"Monario/PQ-testnet-coinbase-authorization/v1\0",
                        &[&self.profile, bytes],
                    ),
                    coinbase_height: Some(height),
                    inputs: Vec::new(),
                    outputs: vec![ChainOutput {
                        value,
                        script: output_lock(key_commitment),
                    }],
                    has_shielded_bundle: false,
                    ironwood: None,
                });
            }
            if Self::transaction_length(self, bytes)? != bytes.len() {
                return Err(ChainError::Invalid);
            }
            let transaction = SpendTransaction::decode(bytes).map_err(|_| ChainError::Invalid)?;
            for input in &transaction.inputs {
                let outpoint = OutPoint {
                    transaction: input.previous_transaction,
                    index: input.previous_index,
                };
                let coin = context
                    .state
                    .coin(&outpoint)
                    .ok_or(ChainError::MissingInput)?;
                if output_key_commitment(&coin.script).is_none() {
                    return Err(ChainError::Invalid);
                }
            }
            transaction
                .validate(self.profile, context.height, |transaction, index| {
                    let coin = context.state.coin(&OutPoint { transaction, index })?;
                    Some(LockedOutput {
                        key_commitment: output_key_commitment(&coin.script)?,
                        value_atoms: coin.value.atoms(),
                    })
                })
                .map_err(|error| match error {
                    Error::MissingInput => ChainError::MissingInput,
                    _ => ChainError::Invalid,
                })?;

            let id = transaction.id().map_err(|_| ChainError::Invalid)?;
            let mut authorizations = Vec::with_capacity(transaction.inputs.len() * 5_370);
            let mut inputs = Vec::with_capacity(transaction.inputs.len());
            for input in &transaction.inputs {
                authorizations.extend_from_slice(
                    &input
                        .authorization
                        .encode()
                        .map_err(|_| ChainError::Invalid)?,
                );
                inputs.push(OutPoint {
                    transaction: input.previous_transaction,
                    index: input.previous_index,
                });
            }
            let authorization_digest = chain_hash(
                b"Monario/PQ-testnet-authorization-digest/v1\0",
                &[&authorizations],
            );
            let outputs = transaction
                .effects
                .outputs
                .iter()
                .map(|output| {
                    Ok(ChainOutput {
                        value: Amount::from_atoms(output.value_atoms)
                            .map_err(|_| ChainError::Invalid)?,
                        script: output_lock(output.key_commitment),
                    })
                })
                .collect::<Result<Vec<_>, ChainError>>()?;

            Ok(VerifiedTransaction {
                id,
                authorization_digest,
                coinbase_height: None,
                inputs,
                outputs,
                has_shielded_bundle: false,
                ironwood: None,
            })
        }

        fn block_commitment(
            &self,
            parent: [u8; 32],
            height: u64,
            transactions: &[([u8; 32], [u8; 32])],
        ) -> Result<[u8; 32], monario_chain::transactions::TransactionError> {
            self.block_commitment_with_state(parent, height, transactions, [0; 32])
        }

        fn block_commitment_with_state(
            &self,
            parent: [u8; 32],
            height: u64,
            transactions: &[([u8; 32], [u8; 32])],
            state_root: [u8; 32],
        ) -> Result<[u8; 32], monario_chain::transactions::TransactionError> {
            let mut entries = Vec::with_capacity(transactions.len() * 64);
            for (id, authorization) in transactions {
                entries.extend_from_slice(id);
                entries.extend_from_slice(authorization);
            }
            Ok(chain_hash(
                b"Monario/PQ-testnet-block-commitment/v1\0",
                &[
                    &self.profile,
                    &parent,
                    &height.to_le_bytes(),
                    &state_root,
                    &entries,
                ],
            ))
        }
    }

    impl Authorization {
        const MAGIC: &'static [u8; 4] = b"MPQA";
        const VERSION: u8 = 1;
        const DOMAIN: &'static [u8] = b"Monario/PQ-transparent-spend-auth/v1\0";
        const PUBLIC_KEY_BYTES: usize = 1_952;
        const SIGNATURE_BYTES: usize = 3_309;
        const MAX_BYTES: usize = 5_500;

        /// Hash a canonical ML-DSA-65 public key for a transparent output lock.
        pub fn key_commitment(public_key: &[u8]) -> Result<[u8; 32], Error> {
            if public_key.len() != Self::PUBLIC_KEY_BYTES
                || ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(public_key).is_err()
            {
                return Err(Error::Encoding);
            }
            let mut digest = Sha256::new();
            digest.update(b"Monario/PQ-transparent-key/v1\0");
            digest.update(public_key);
            Ok(digest.finalize().into())
        }

        /// Sign the profile, spent outpoint, and canonical transaction effects.
        pub fn sign(
            key: &ExpandedSigningKey<MlDsa65>,
            profile: [u8; 32],
            previous_transaction: [u8; 32],
            previous_index: u32,
            effects: &TransactionEffects,
        ) -> Result<Self, Error> {
            if profile == [0; 32] || previous_transaction == [0; 32] {
                return Err(Error::Encoding);
            }
            let effects_digest = effects.digest()?;
            let public_key = key.verifying_key().encode().as_slice().to_vec();
            let preimage = Self::preimage(
                profile,
                previous_transaction,
                previous_index,
                effects_digest,
            );
            let mut rng = getrandom::SysRng;
            let signature = key
                .try_sign_with_rng(&mut rng, &preimage)
                .map_err(|_| Error::Signature)?
                .to_bytes()
                .as_slice()
                .to_vec();
            Ok(Self {
                profile,
                previous_transaction,
                previous_index,
                effects_digest,
                public_key,
                signature,
            })
        }

        /// Verify all expected transaction fields and the encoded signature.
        pub fn verify(
            &self,
            expected_profile: [u8; 32],
            expected_key_commitment: [u8; 32],
            expected_previous_transaction: [u8; 32],
            expected_previous_index: u32,
            effects: &TransactionEffects,
        ) -> Result<(), Error> {
            let expected_effects_digest = effects.digest()?;
            if self.profile != expected_profile
                || self.previous_transaction != expected_previous_transaction
                || self.previous_index != expected_previous_index
                || self.effects_digest != expected_effects_digest
                || self.profile == [0; 32]
                || Self::key_commitment(&self.public_key)? != expected_key_commitment
                || self.previous_transaction == [0; 32]
                || self.effects_digest == [0; 32]
                || self.public_key.len() != Self::PUBLIC_KEY_BYTES
                || self.signature.len() != Self::SIGNATURE_BYTES
            {
                return Err(Error::Encoding);
            }
            let public_key =
                ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(self.public_key.as_slice())
                    .map_err(|_| Error::Encoding)?;
            let signature = EncodedSignature::<MlDsa65>::try_from(self.signature.as_slice())
                .map_err(|_| Error::Encoding)?;
            let signature = Signature::<MlDsa65>::decode(&signature).ok_or(Error::Encoding)?;
            ml_dsa::VerifyingKey::<MlDsa65>::decode(&public_key)
                .verify(
                    &Self::preimage(
                        self.profile,
                        self.previous_transaction,
                        self.previous_index,
                        self.effects_digest,
                    ),
                    &signature,
                )
                .map_err(|_| Error::Signature)
        }

        /// Encode the versioned authorization with fixed-width canonical fields.
        pub fn encode(&self) -> Result<Vec<u8>, Error> {
            if self.public_key.len() != Self::PUBLIC_KEY_BYTES
                || self.signature.len() != Self::SIGNATURE_BYTES
            {
                return Err(Error::Encoding);
            }
            let mut bytes = Vec::with_capacity(Self::MAX_BYTES);
            bytes.extend_from_slice(Self::MAGIC);
            bytes.push(Self::VERSION);
            bytes.extend_from_slice(&self.profile);
            bytes.extend_from_slice(&self.previous_transaction);
            bytes.extend_from_slice(&self.previous_index.to_le_bytes());
            bytes.extend_from_slice(&self.effects_digest);
            bytes.extend_from_slice(&(Self::PUBLIC_KEY_BYTES as u16).to_le_bytes());
            bytes.extend_from_slice(&(Self::SIGNATURE_BYTES as u16).to_le_bytes());
            bytes.extend_from_slice(&self.public_key);
            bytes.extend_from_slice(&self.signature);
            if bytes.len() > Self::MAX_BYTES {
                return Err(Error::Encoding);
            }
            Ok(bytes)
        }

        /// Parse only the exact v1 canonical length; trailing bytes are forbidden.
        pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
            const HEADER: usize = 4 + 1 + 32 + 32 + 4 + 32 + 2 + 2;
            if bytes.len() != HEADER + Self::PUBLIC_KEY_BYTES + Self::SIGNATURE_BYTES
                || bytes.len() > Self::MAX_BYTES
                || &bytes[..4] != Self::MAGIC
                || bytes[4] != Self::VERSION
            {
                return Err(Error::Encoding);
            }
            let profile = bytes[5..37].try_into().map_err(|_| Error::Encoding)?;
            let previous_transaction = bytes[37..69].try_into().map_err(|_| Error::Encoding)?;
            let previous_index =
                u32::from_le_bytes(bytes[69..73].try_into().map_err(|_| Error::Encoding)?);
            let effects_digest = bytes[73..105].try_into().map_err(|_| Error::Encoding)?;
            let public_key_len =
                u16::from_le_bytes(bytes[105..107].try_into().map_err(|_| Error::Encoding)?)
                    as usize;
            let signature_len =
                u16::from_le_bytes(bytes[107..109].try_into().map_err(|_| Error::Encoding)?)
                    as usize;
            if public_key_len != Self::PUBLIC_KEY_BYTES
                || signature_len != Self::SIGNATURE_BYTES
                || profile == [0; 32]
                || previous_transaction == [0; 32]
                || effects_digest == [0; 32]
            {
                return Err(Error::Encoding);
            }
            let key_end = HEADER + public_key_len;
            Ok(Self {
                profile,
                previous_transaction,
                previous_index,
                effects_digest,
                public_key: bytes[HEADER..key_end].to_vec(),
                signature: bytes[key_end..].to_vec(),
            })
        }

        fn preimage(
            profile: [u8; 32],
            previous_transaction: [u8; 32],
            previous_index: u32,
            effects_digest: [u8; 32],
        ) -> Vec<u8> {
            let mut preimage = Vec::with_capacity(Self::DOMAIN.len() + 32 + 32 + 4 + 32);
            preimage.extend_from_slice(Self::DOMAIN);
            preimage.extend_from_slice(&profile);
            preimage.extend_from_slice(&previous_transaction);
            preimage.extend_from_slice(&previous_index.to_le_bytes());
            preimage.extend_from_slice(&effects_digest);
            preimage
        }
    }
}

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
        let first_path = first_dir.path().join("first.sqlite");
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
        let second_path = second_dir.path().join("second.sqlite");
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
