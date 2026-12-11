#![forbid(unsafe_code)]

pub mod transaction_auth {
    use ml_dsa::{
        EncodedSignature, ExpandedSigningKey, MlDsa65, Signature, SignatureEncoding, Verifier,
        signature::RandomizedSigner,
    };
    use sha2::{Digest, Sha256, Sha384};

    const HASH_BYTES: usize = 48;

    /// One canonical transparent output in the isolated spend prototype.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Output {
        /// Domain-separated hash of the receiver's ML-DSA-65 public key.
        pub key_commitment: [u8; HASH_BYTES],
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
        const VERSION: u8 = 2;
        const DOMAIN: &'static [u8] = b"Monario/PQ-transparent-effects/v2\0";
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
                || outputs.iter().any(|output| {
                    output.key_commitment == [0; HASH_BYTES] || output.value_atoms == 0
                })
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

        /// Return the canonical, bounded v2 effects encoding.
        pub fn encode(&self) -> Result<Vec<u8>, Error> {
            if self.outputs.is_empty()
                || self.outputs.len() > Self::MAX_OUTPUTS
                || self.expiry_height == 0
                || self.outputs.iter().any(|output| {
                    output.key_commitment == [0; HASH_BYTES] || output.value_atoms == 0
                })
                || self
                    .outputs
                    .iter()
                    .try_fold(0_u64, |sum, output| sum.checked_add(output.value_atoms))
                    .is_none()
            {
                return Err(Error::Encoding);
            }
            let output_count = u16::try_from(self.outputs.len()).map_err(|_| Error::Encoding)?;
            let mut bytes = Vec::with_capacity(Self::HEADER_BYTES + self.outputs.len() * 56);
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
                || bytes.len() > Self::HEADER_BYTES + Self::MAX_OUTPUTS * 56
                || &bytes[..4] != Self::MAGIC
                || bytes[4] != Self::VERSION
            {
                return Err(Error::Encoding);
            }
            let output_count =
                u16::from_le_bytes(bytes[5..7].try_into().map_err(|_| Error::Encoding)?) as usize;
            if output_count == 0
                || output_count > Self::MAX_OUTPUTS
                || bytes.len() != Self::HEADER_BYTES + output_count * 56
            {
                return Err(Error::Encoding);
            }
            let mut outputs = Vec::with_capacity(output_count);
            let mut cursor = 7;
            for _ in 0..output_count {
                let key_commitment = bytes[cursor..cursor + HASH_BYTES]
                    .try_into()
                    .map_err(|_| Error::Encoding)?;
                let value_atoms = u64::from_le_bytes(
                    bytes[cursor + HASH_BYTES..cursor + HASH_BYTES + 8]
                        .try_into()
                        .map_err(|_| Error::Encoding)?,
                );
                outputs.push(Output {
                    key_commitment,
                    value_atoms,
                });
                cursor += 56;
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
        pub fn digest(&self) -> Result<[u8; HASH_BYTES], Error> {
            let encoded = self.encode()?;
            let mut digest = Sha384::new();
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
        effects_digest: [u8; HASH_BYTES],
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
        pub key_commitment: [u8; HASH_BYTES],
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
        const VERSION: u8 = 2;
        const DOMAIN: &'static [u8] = b"Monario/PQ-transparent-txid/v2\0";
        const HEADER_BYTES: usize = 4 + 1 + 2 + 4;
        const INPUT_BYTES: usize = 32 + 4 + 5_386;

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
                    || authorization.len() != 5_386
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
                        + TransactionEffects::MAX_OUTPUTS * 56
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
                let authorization = Authorization::decode(&bytes[cursor..cursor + 5_386])?;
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
                cursor += 5_386;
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
                .and_then(|n| n.checked_add(TransactionEffects::MAX_OUTPUTS * 56))
                .ok_or(Error::Encoding)?;
            if total_len > maximum || bytes.len() < total_len {
                return Err(Error::Encoding);
            }

            for input_index in 0..input_count {
                let start = Self::HEADER_BYTES + input_index * Self::INPUT_BYTES + 36;
                let auth = &bytes[start..start + 5_386];
                if &auth[..4] != Authorization::MAGIC
                    || auth[4] != Authorization::VERSION
                    || u16::from_le_bytes(auth[121..123].try_into().map_err(|_| Error::Encoding)?)
                        as usize
                        != 1_952
                    || u16::from_le_bytes(auth[123..125].try_into().map_err(|_| Error::Encoding)?)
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
                || effects.len() != TransactionEffects::HEADER_BYTES + output_count * 56
            {
                return Err(Error::Encoding);
            }
            Ok(total_len)
        }
    }

    const PQ_OUTPUT_LOCK: &[u8; 4] = b"MPQO";

    fn output_lock(commitment: [u8; HASH_BYTES]) -> Vec<u8> {
        [PQ_OUTPUT_LOCK.as_slice(), commitment.as_slice()].concat()
    }

    fn output_key_commitment(script: &[u8]) -> Option<[u8; HASH_BYTES]> {
        if script.len() != 4 + HASH_BYTES || &script[..4] != PQ_OUTPUT_LOCK {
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
    const PQ_COINBASE_VERSION: u8 = 2;
    const PQ_COINBASE_BYTES: usize = 4 + 1 + 8 + 8 + HASH_BYTES;

    /// Encode a prototype coinbase paying a committed ML-DSA key. Chain rules
    /// still enforce the block height and maximum miner reward.
    pub fn encode_coinbase(
        height: u64,
        value_atoms: u64,
        key_commitment: [u8; HASH_BYTES],
    ) -> Result<Vec<u8>, Error> {
        if height == 0 || value_atoms == 0 || key_commitment == [0; HASH_BYTES] {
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
            chain_hash(b"Monario/PQ-testnet-transparent-consensus/v2\0", &[])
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
                let key_commitment: [u8; HASH_BYTES] = bytes[21..21 + HASH_BYTES]
                    .try_into()
                    .map_err(|_| ChainError::Invalid)?;
                if height == 0 || height != context.height || key_commitment == [0; HASH_BYTES] {
                    return Err(ChainError::Invalid);
                }
                let value = Amount::from_atoms(value_atoms).map_err(|_| ChainError::Invalid)?;
                return Ok(VerifiedTransaction {
                    id: chain_hash(
                        b"Monario/PQ-testnet-coinbase-id/v2\0",
                        &[&self.profile, bytes],
                    ),
                    authorization_digest: chain_hash(
                        b"Monario/PQ-testnet-coinbase-authorization/v2\0",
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
            let mut authorizations = Vec::with_capacity(transaction.inputs.len() * 5_386);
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
                b"Monario/PQ-testnet-authorization-digest/v2\0",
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
                b"Monario/PQ-testnet-block-commitment/v2\0",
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
        const VERSION: u8 = 2;
        const DOMAIN: &'static [u8] = b"Monario/PQ-transparent-spend-auth/v2\0";
        const PUBLIC_KEY_BYTES: usize = 1_952;
        const SIGNATURE_BYTES: usize = 3_309;
        const MAX_BYTES: usize = 5_516;

        /// Hash a canonical ML-DSA-65 public key for a transparent output lock.
        pub fn key_commitment(public_key: &[u8]) -> Result<[u8; HASH_BYTES], Error> {
            if public_key.len() != Self::PUBLIC_KEY_BYTES
                || ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(public_key).is_err()
            {
                return Err(Error::Encoding);
            }
            let mut digest = Sha384::new();
            digest.update(b"Monario/PQ-transparent-key/v2\0");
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
            expected_key_commitment: [u8; HASH_BYTES],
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
                || self.effects_digest == [0; HASH_BYTES]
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

        /// Parse only the exact v2 canonical length; trailing bytes are forbidden.
        pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
            const HEADER: usize = 4 + 1 + 32 + 32 + 4 + HASH_BYTES + 2 + 2;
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
            let effects_digest = bytes[73..73 + HASH_BYTES]
                .try_into()
                .map_err(|_| Error::Encoding)?;
            let public_key_len = u16::from_le_bytes(
                bytes[73 + HASH_BYTES..75 + HASH_BYTES]
                    .try_into()
                    .map_err(|_| Error::Encoding)?,
            ) as usize;
            let signature_len = u16::from_le_bytes(
                bytes[75 + HASH_BYTES..77 + HASH_BYTES]
                    .try_into()
                    .map_err(|_| Error::Encoding)?,
            ) as usize;
            if public_key_len != Self::PUBLIC_KEY_BYTES
                || signature_len != Self::SIGNATURE_BYTES
                || profile == [0; 32]
                || previous_transaction == [0; 32]
                || effects_digest == [0; HASH_BYTES]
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
            effects_digest: [u8; HASH_BYTES],
        ) -> Vec<u8> {
            let mut preimage = Vec::with_capacity(Self::DOMAIN.len() + 32 + 32 + 4 + HASH_BYTES);
            preimage.extend_from_slice(Self::DOMAIN);
            preimage.extend_from_slice(&profile);
            preimage.extend_from_slice(&previous_transaction);
            preimage.extend_from_slice(&previous_index.to_le_bytes());
            preimage.extend_from_slice(&effects_digest);
            preimage
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn signed_input(
            key: &ExpandedSigningKey<MlDsa65>,
            profile: [u8; 32],
            previous_transaction: [u8; 32],
            previous_index: u32,
            effects: &TransactionEffects,
        ) -> SpendInput {
            SpendInput {
                previous_transaction,
                previous_index,
                authorization: Authorization::sign(
                    key,
                    profile,
                    previous_transaction,
                    previous_index,
                    effects,
                )
                .unwrap(),
            }
        }

        fn key() -> ExpandedSigningKey<MlDsa65> {
            ExpandedSigningKey::from_seed(&ml_dsa::Seed::from([7; 32]))
        }

        fn make_effects(value_atoms: u64, expiry_height: u64) -> TransactionEffects {
            TransactionEffects::new(
                vec![Output {
                    key_commitment: [9; HASH_BYTES],
                    value_atoms,
                }],
                1,
                expiry_height,
            )
            .unwrap()
        }

        #[test]
        fn spend_signature_binds_profile_outpoint_effects_and_expiry() {
            let key = key();
            let profile = [3; 32];
            let previous_transaction = [5; 32];
            let effects = make_effects(99, 10);
            let input = signed_input(&key, profile, previous_transaction, 2, &effects);
            let transaction = SpendTransaction::new(vec![input.clone()], effects.clone()).unwrap();
            let lookup = |transaction, index| {
                (transaction == previous_transaction && index == 2).then_some(LockedOutput {
                    key_commitment: Authorization::key_commitment(
                        key.verifying_key().encode().as_slice(),
                    )
                    .unwrap(),
                    value_atoms: 100,
                })
            };

            assert_eq!(transaction.validate(profile, 9, lookup), Ok(()));
            assert_eq!(
                transaction.validate([4; 32], 9, lookup),
                Err(Error::Encoding)
            );
            assert_eq!(
                transaction.validate(profile, 10, lookup),
                Err(Error::Expired)
            );

            let changed_effects = make_effects(98, 10);
            let changed = SpendTransaction::new(vec![input.clone()], changed_effects).unwrap();
            assert_eq!(changed.validate(profile, 9, lookup), Err(Error::Encoding));

            let wrong_outpoint = SpendTransaction::new(
                vec![SpendInput {
                    previous_transaction: [6; 32],
                    ..input.clone()
                }],
                effects.clone(),
            )
            .unwrap();
            assert_eq!(
                wrong_outpoint.validate(profile, 9, lookup),
                Err(Error::MissingInput)
            );

            let duplicate = SpendTransaction::new(vec![input.clone(), input], effects).unwrap();
            assert_eq!(
                duplicate.validate(profile, 9, lookup),
                Err(Error::DuplicateInput)
            );
        }

        #[test]
        fn spend_rejects_value_mismatch_and_noncanonical_bytes() {
            let key = key();
            let profile = [3; 32];
            let previous_transaction = [5; 32];
            let effects = make_effects(99, 10);
            let input = signed_input(&key, profile, previous_transaction, 0, &effects);
            let transaction = SpendTransaction::new(vec![input], effects).unwrap();
            let commitment =
                Authorization::key_commitment(key.verifying_key().encode().as_slice()).unwrap();
            assert_eq!(
                transaction.validate(profile, 9, |_, _| {
                    Some(LockedOutput {
                        key_commitment: commitment,
                        value_atoms: 101,
                    })
                }),
                Err(Error::ValueMismatch)
            );

            let encoded = transaction.encode().unwrap();
            assert_eq!(SpendTransaction::decode(&encoded).unwrap(), transaction);
            let mut trailing = encoded;
            trailing.push(0);
            assert_eq!(SpendTransaction::decode(&trailing), Err(Error::Encoding));
        }
    }
}
