//! Version-1 deterministic wallet derivation and encrypted storage. No network services.
//! Seeds must be high-entropy bytes, not passwords. Secret exports are explicit.
mod bip32_key;
#[cfg(feature = "pq-shielded-testnet")]
pub mod pq_shielded;
pub mod storage;
use hmac::{Hmac, KeyInit, Mac};
pub use monario_address::{Address, Network};
use monario_address::{PrivateReceiver, Receiver, TransparentReceiver};
use sha2::{Digest, Sha256, Sha512};
#[cfg(feature = "pq-testnet")]
use sha2::Sha384;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Provisional numeric derivation coin type; not a SLIP-44 registration.
pub const COIN_TYPE: u32 = 0x004f_5645;
/// Version of the recovery/derivation contract; unrelated to transaction versions.
pub const DERIVATION_VERSION: u8 = 1;
/// Wallet policy limit for transparent inputs per transaction. Consensus and
/// transaction-size limits permit more; 2048 inputs stay around 307 KB and let a
/// wallet consolidate thousands of small rewards into a normal payment.
pub const MAX_TRANSPARENT_INPUTS: usize = 2048;
/// Wallet policy limit for private note inputs, which require expensive proofs.
pub const MAX_PRIVATE_INPUTS: usize = 32;

/// External receiving addresses or internal change addresses, never arbitrary paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Addresses exposed for incoming payments.
    External,
    /// Separate internal/change destinations.
    Internal,
}
impl Scope {
    fn number(self) -> u32 {
        match self {
            Self::External => 0,
            Self::Internal => 1,
        }
    }
    fn private(self) -> orchard::keys::Scope {
        match self {
            Self::External => orchard::keys::Scope::External,
            Self::Internal => orchard::keys::Scope::Internal,
        }
    }
}

/// Imported or OS-generated seed. No implicit Clone, serialization or display.
/// The owned buffer is zeroized on drop; callers own any imported/exported copies.
pub struct Seed(Zeroizing<Vec<u8>>);
impl Seed {
    /// Import exactly 32 or 64 high-entropy bytes. Passwords/mnemonics are not parsed.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if !matches!(bytes.len(), 32 | 64) {
            return Err(Error::SeedLength);
        }
        Ok(Self(Zeroizing::new(bytes.to_vec())))
    }
    /// Generate 32 bytes using the operating system CSPRNG, failing closed on error.
    /// This does not persist a seed, create a wallet file or launch a service.
    pub fn generate() -> Result<Self, Error> {
        Self::generate_with(|bytes| getrandom::fill(bytes).map_err(|_| ()))
    }
    fn generate_with(fill: impl FnOnce(&mut [u8]) -> Result<(), ()>) -> Result<Self, Error> {
        let mut bytes = Zeroizing::new(vec![0; 32]);
        fill(&mut bytes).map_err(|_| Error::Entropy)?;
        Ok(Self(bytes))
    }
    /// Explicitly borrow secret seed bytes for backup; never log or format them.
    pub fn expose_for_backup(&self) -> &[u8] {
        &self.0
    }
    /// Derive the opt-in ML-DSA-65 testnet/regtest receiver for a validation profile.
    /// Mainnet derivation is rejected. This experimental key path is disabled unless the
    /// `pq-testnet` feature is enabled.
    #[cfg(feature = "pq-testnet")]
    pub fn pq_testnet_key(
        &self,
        network: Network,
        profile: [u8; 32],
        account: u32,
        scope: Scope,
        index: u32,
    ) -> Result<PqTransparentKey, Error> {
        if account >= 1 << 31 || index >= 1 << 31 {
            return Err(Error::Index);
        }
        if profile == [0; 32] || network == Network::Main {
            return Err(Error::Derivation);
        }
        let network_code = match network {
            Network::Test => 1,
            Network::Regtest => 2,
            Network::Main => unreachable!("mainnet was rejected above"),
        };
        let derived = prf(
            b"Monario/PQ-wallet-key/v1\0",
            &[
                &[network_code],
                &profile,
                &account.to_be_bytes(),
                &scope.number().to_be_bytes(),
                &index.to_be_bytes(),
                &self.0,
            ],
        );
        let mut seed_bytes = Zeroizing::new([0; 32]);
        seed_bytes.copy_from_slice(&derived[..32]);
        let signing_key = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa65>::from_seed(
            &ml_dsa::Seed::from(*seed_bytes),
        );
        let public_key = signing_key.verifying_key().encode();
        let mut hash = Sha384::new();
        hash.update(b"Monario/PQ-transparent-key/v2\0");
        hash.update(public_key.as_slice());
        let key_commitment: [u8; 48] = hash.finalize().into();
        let address = monario_address::pq::PqAddress::new(network, profile, key_commitment)
            .map_err(|_| Error::Derivation)?;
        Ok(PqTransparentKey {
            signing_key,
            address,
            profile,
        })
    }
    fn domain_seed(&self, network: Network, pool: u8) -> Zeroizing<[u8; 64]> {
        let network = match network {
            Network::Main => 0,
            Network::Test => 1,
            Network::Regtest => 2,
        };
        prf(b"Monario/wallet-seed/v1\0", &[&[network, pool], &self.0])
    }
    /// Derive m/44'/COIN_TYPE'/account'/scope/index from the transparent domain.
    /// Account and index must be below 2^31. Invalid BIP32 children return errors;
    /// the implementation never silently changes the requested index.
    pub fn transparent_key(
        &self,
        network: Network,
        account: u32,
        scope: Scope,
        index: u32,
    ) -> Result<TransparentKey, Error> {
        if account >= 1 << 31 || index >= 1 << 31 {
            return Err(Error::Index);
        }
        let seed = self.domain_seed(network, 0);
        let mut node = bip32_key::Node::master(seed.as_slice())?;
        for (number, hardened) in [
            (44, true),
            (COIN_TYPE, true),
            (account, true),
            (scope.number(), false),
            (index, false),
        ] {
            node = node.child(number, hardened)?;
        }
        Ok(TransparentKey {
            network,
            secret: node.into_key(),
        })
    }
    /// Derive the Ironwood account through upstream ZIP32 at
    /// m/32'/COIN_TYPE'/account' from the separate private domain.
    pub fn private_account(&self, network: Network, account: u32) -> Result<PrivateAccount, Error> {
        let account = zip32::AccountId::try_from(account).map_err(|_| Error::Index)?;
        let seed = self.domain_seed(network, 1);
        let secret =
            orchard::keys::SpendingKey::from_zip32_seed(seed.as_slice(), COIN_TYPE, account)
                .map_err(|_| Error::Derivation)?;
        Ok(PrivateAccount { network, secret })
    }
}

/// Experimental ML-DSA-65 key and receiver, available only with `pq-testnet`.
#[cfg(feature = "pq-testnet")]
pub struct PqTransparentKey {
    signing_key: ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa65>,
    address: monario_address::pq::PqAddress,
    profile: [u8; 32],
}

#[cfg(feature = "pq-testnet")]
impl PqTransparentKey {
    /// Borrow the expanded secret key for experimental signing.
    pub fn signing_key(&self) -> &ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa65> {
        &self.signing_key
    }

    /// Return the network and profile-bound public receiver.
    pub fn address(&self) -> monario_address::pq::PqAddress {
        self.address
    }

    /// Sign one input authorization in the isolated PQ testnet consensus format.
    /// The profile must match the one used to derive this key.
    pub fn sign_authorization(
        &self,
        profile: [u8; 32],
        previous_transaction: [u8; 32],
        previous_index: u32,
        effects: &monario_pq_consensus::transaction_auth::TransactionEffects,
    ) -> Result<
        monario_pq_consensus::transaction_auth::Authorization,
        monario_pq_consensus::transaction_auth::Error,
    > {
        if profile != self.profile {
            return Err(monario_pq_consensus::transaction_auth::Error::Encoding);
        }
        monario_pq_consensus::transaction_auth::Authorization::sign(
            &self.signing_key,
            self.profile,
            previous_transaction,
            previous_index,
            effects,
        )
    }
}
impl ZeroizeOnDrop for Seed {}
impl core::fmt::Debug for Seed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Seed([REDACTED])")
    }
}

/// A derived transparent signing key with a zeroizing owned byte buffer.
pub struct TransparentKey {
    network: Network,
    secret: Zeroizing<[u8; 32]>,
}
impl TransparentKey {
    /// Explicit secret borrowing for signing; caller-created copies remain caller-owned.
    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.secret
    }
    /// Return the canonical compressed secp256k1 public key.
    pub fn public_key(&self) -> [u8; 33] {
        bip32_key::public_key(&self.secret)
    }
    /// Generate the network-bound P2PKH address of the compressed public key.
    pub fn address(&self) -> Address {
        let hash = ripemd::Ripemd160::digest(Sha256::digest(self.public_key()));
        Address::new(
            self.network,
            Receiver::Transparent(TransparentReceiver::PublicKeyHash(hash.into())),
        )
    }
}
impl ZeroizeOnDrop for TransparentKey {}
impl core::fmt::Debug for TransparentKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TransparentKey([REDACTED])")
    }
}

/// An Ironwood account spending key. The upstream zeroize feature is mandatory.
pub struct PrivateAccount {
    network: Network,
    secret: orchard::keys::SpendingKey,
}
impl PrivateAccount {
    /// Explicitly borrow the spending key for the pinned Ironwood transaction backend.
    pub fn expose_spending_key(&self) -> &orchard::keys::SpendingKey {
        &self.secret
    }
    /// Derive an external/internal address at an exact 88-bit diversifier index.
    /// No address index is silently wrapped, advanced or reused.
    pub fn address(&self, scope: Scope, index: u128) -> Result<Address, Error> {
        let index = zip32::DiversifierIndex::try_from(index).map_err(|_| Error::Index)?;
        let viewing = orchard::keys::FullViewingKey::from(&self.secret);
        let raw = viewing
            .address_at(index, scope.private())
            .to_raw_address_bytes();
        let receiver = PrivateReceiver::from_raw(raw).map_err(|_| Error::Derivation)?;
        Ok(Address::new(self.network, Receiver::Private(receiver)))
    }
}
impl ZeroizeOnDrop for PrivateAccount {}
impl core::fmt::Debug for PrivateAccount {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PrivateAccount([REDACTED])")
    }
}

/// Fail-closed derivation errors, containing no seed/key/path material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A seed is not exactly 32 or 64 bytes.
    SeedLength,
    /// The OS randomness source failed; there is no fallback entropy source.
    Entropy,
    /// Account, address or diversifier index is outside its exact range.
    Index,
    /// A master/child scalar or upstream private derivation was invalid.
    Derivation,
    /// A post-quantum note could not be decrypted or failed opening validation.
    Crypto,
}
impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Monario wallet: {self:?}")
    }
}
impl std::error::Error for Error {}

fn prf(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC accepts arbitrary key lengths");
    for part in parts {
        mac.update(part);
    }
    let mut output = mac.finalize().into_bytes();
    let mut bytes = Zeroizing::new([0; 64]);
    bytes.copy_from_slice(&output);
    output.as_mut_slice().zeroize();
    bytes
}

#[cfg(test)]
mod tests;
