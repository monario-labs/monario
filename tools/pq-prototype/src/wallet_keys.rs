//! Isolated deterministic transparent-key and receiver-address prototype.
use bech32::{Bech32m, Hrp, primitives::decode::CheckedHrpstring};
use hmac::{Hmac, Mac, digest::KeyInit};
use ml_dsa::{ExpandedSigningKey, MlDsa65};
use sha2::{Digest, Sha256};
use sha2_11::Sha512;
use zeroize::{Zeroize, Zeroizing};

const ADDRESS_VERSION: u8 = 1;
const ADDRESS_BYTES: usize = 1 + 16 + 32;
const MAX_ADDRESS_LEN: usize = 90;
const KEY_DERIVATION_DOMAIN: &[u8] = b"Monario/PQ-wallet-key/v1\0";
const PROFILE_TAG_DOMAIN: &[u8] = b"Monario/PQ-wallet-profile-tag/v1\0";

/// Network namespace for prototype PQ transparent addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    /// Proposed primary-chain namespace.
    Main,
    /// Test-chain namespace.
    Test,
    /// Local regression-chain namespace.
    Regtest,
}

impl Network {
    fn code(self) -> u8 {
        match self {
            Self::Main => 0,
            Self::Test => 1,
            Self::Regtest => 2,
        }
    }

    fn hrp(self) -> Hrp {
        let value = match self {
            Self::Main => "mpq",
            Self::Test => "tpq",
            Self::Regtest => "rpq",
        };
        Hrp::parse(value).expect("fixed valid lowercase HRP")
    }
}

/// A transparent receiver containing a profile fingerprint and ML-DSA key commitment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqAddress {
    network: Network,
    profile_tag: [u8; 16],
    key_commitment: [u8; 32],
}

impl PqAddress {
    /// Construct a receiver from its full validation profile and key commitment.
    pub fn new(
        network: Network,
        profile: [u8; 32],
        key_commitment: [u8; 32],
    ) -> Result<Self, Error> {
        if profile == [0; 32] || key_commitment == [0; 32] {
            return Err(Error::InvalidReceiver);
        }
        Ok(Self {
            network,
            profile_tag: profile_tag(profile),
            key_commitment,
        })
    }

    /// Return the receiver key commitment.
    pub fn key_commitment(self) -> [u8; 32] {
        self.key_commitment
    }

    /// Encode this receiver using the prototype's versioned Bech32m namespace.
    pub fn encode(self) -> String {
        let mut payload = [0; ADDRESS_BYTES];
        payload[0] = ADDRESS_VERSION;
        payload[1..17].copy_from_slice(&self.profile_tag);
        payload[17..].copy_from_slice(&self.key_commitment);
        bech32::encode::<Bech32m>(self.network.hrp(), &payload)
            .expect("fixed bounded address payload")
    }

    /// Decode an address only for the caller-selected network and validation profile.
    pub fn decode(
        encoded: &str,
        expected_network: Network,
        expected_profile: [u8; 32],
    ) -> Result<Self, Error> {
        if encoded.is_empty() || encoded.len() > MAX_ADDRESS_LEN || !encoded.is_ascii() {
            return Err(Error::Encoding);
        }
        let checked = CheckedHrpstring::new::<Bech32m>(encoded).map_err(|_| Error::Encoding)?;
        checked
            .validate_segwit_padding()
            .map_err(|_| Error::Encoding)?;
        if checked.hrp() != expected_network.hrp() || expected_profile == [0; 32] {
            return Err(Error::InvalidReceiver);
        }
        if checked.byte_iter().len() != ADDRESS_BYTES {
            return Err(Error::Encoding);
        }
        let mut payload = [0; ADDRESS_BYTES];
        for (out, byte) in payload.iter_mut().zip(checked.byte_iter()) {
            *out = byte;
        }
        if payload[0] != ADDRESS_VERSION
            || payload[1..17] != profile_tag(expected_profile)
            || payload[17..] == [0; 32]
        {
            return Err(Error::InvalidReceiver);
        }
        Ok(Self {
            network: expected_network,
            profile_tag: payload[1..17].try_into().map_err(|_| Error::Encoding)?,
            key_commitment: payload[17..].try_into().map_err(|_| Error::Encoding)?,
        })
    }
}

/// Deterministic ML-DSA-65 key derived for one account and address index.
pub struct DerivedKey {
    signing_key: ExpandedSigningKey<MlDsa65>,
    address: PqAddress,
}

impl DerivedKey {
    /// Borrow the key for signing. The key type zeroizes its secret state on drop.
    pub fn signing_key(&self) -> &ExpandedSigningKey<MlDsa65> {
        &self.signing_key
    }

    /// Return the corresponding public receiver address.
    pub fn address(&self) -> PqAddress {
        self.address
    }
}

/// Derive a testable ML-DSA-65 receiver from a high-entropy 32- or 64-byte seed.
/// Account and address indices are restricted to the non-hardened 31-bit range.
pub fn derive_key(
    seed: &[u8],
    network: Network,
    profile: [u8; 32],
    account: u32,
    index: u32,
) -> Result<DerivedKey, Error> {
    if !matches!(seed.len(), 32 | 64) {
        return Err(Error::SeedLength);
    }
    if account >= 1 << 31 || index >= 1 << 31 {
        return Err(Error::Index);
    }
    if profile == [0; 32] {
        return Err(Error::InvalidReceiver);
    }

    let mut mac = Hmac::<Sha512>::new_from_slice(KEY_DERIVATION_DOMAIN)
        .expect("HMAC accepts arbitrary key lengths");
    mac.update(&[network.code()]);
    mac.update(&profile);
    mac.update(&account.to_be_bytes());
    mac.update(&index.to_be_bytes());
    mac.update(seed);
    let mut output = mac.finalize().into_bytes();
    let mut key_seed = Zeroizing::new([0; 32]);
    key_seed.copy_from_slice(&output[..32]);
    output.as_mut_slice().zeroize();

    let ml_dsa_seed = ml_dsa::Seed::from(*key_seed);
    let signing_key = ExpandedSigningKey::<MlDsa65>::from_seed(&ml_dsa_seed);
    let public_key = signing_key.verifying_key().encode();
    let key_commitment =
        crate::transaction_auth::Authorization::key_commitment(public_key.as_slice())
            .map_err(|_| Error::InvalidReceiver)?;
    let address = PqAddress::new(network, profile, key_commitment)?;
    Ok(DerivedKey {
        signing_key,
        address,
    })
}

fn profile_tag(profile: [u8; 32]) -> [u8; 16] {
    let mut hash = Sha256::new();
    hash.update(PROFILE_TAG_DOMAIN);
    hash.update(profile);
    hash.finalize()[..16]
        .try_into()
        .expect("fixed digest width")
}

/// Prototype derivation and receiver errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The wallet seed must contain exactly 32 or 64 bytes.
    SeedLength,
    /// Account or address index is outside its 31-bit range.
    Index,
    /// Address checksum, encoding, version, namespace, or profile is invalid.
    Encoding,
    /// Receiver or profile values are invalid for this derivation.
    InvalidReceiver,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_keys_are_stable_and_bound_to_network_profile_and_index() {
        let seed = [0x42; 32];
        let profile = [0x51; 32];
        let first = derive_key(&seed, Network::Test, profile, 3, 7).unwrap();
        assert_eq!(
            first.address().encode(),
            "tpq1q8cqz92vmarj6vvvn8nx32fg6lkugfspeh5cxqu7y6w6tp64etxvalqs9w73wtxjef27yx3uqnqp6nqyj4c99"
        );
        let repeated = derive_key(&seed, Network::Test, profile, 3, 7).unwrap();
        assert_eq!(first.address(), repeated.address());
        assert_eq!(
            first.signing_key().verifying_key().encode(),
            repeated.signing_key().verifying_key().encode()
        );
        for (network, other_profile, account, index) in [
            (Network::Main, profile, 3, 7),
            (Network::Test, [0x52; 32], 3, 7),
            (Network::Test, profile, 4, 7),
            (Network::Test, profile, 3, 8),
        ] {
            assert_ne!(
                derive_key(&seed, network, other_profile, account, index)
                    .unwrap()
                    .address(),
                first.address()
            );
        }
    }

    #[test]
    fn address_round_trip_rejects_wrong_network_profile_and_mutations() {
        let address = derive_key(&[0x62; 64], Network::Test, [0x63; 32], 0, 0)
            .unwrap()
            .address();
        let encoded = address.encode();
        assert!(encoded.len() <= MAX_ADDRESS_LEN);
        assert_eq!(
            PqAddress::decode(&encoded, Network::Test, [0x63; 32]),
            Ok(address)
        );
        assert_eq!(
            PqAddress::decode(&encoded, Network::Main, [0x63; 32]),
            Err(Error::InvalidReceiver)
        );
        assert_eq!(
            PqAddress::decode(&encoded, Network::Test, [0x64; 32]),
            Err(Error::InvalidReceiver)
        );
        let mut altered = encoded.into_bytes();
        altered[10] = if altered[10] == b'q' { b'p' } else { b'q' };
        assert!(
            PqAddress::decode(
                core::str::from_utf8(&altered).unwrap(),
                Network::Test,
                [0x63; 32]
            )
            .is_err()
        );
    }

    #[test]
    fn derivation_rejects_short_seed_zero_profile_and_out_of_range_indices() {
        assert_eq!(
            derive_key(&[1; 31], Network::Test, [1; 32], 0, 0).err(),
            Some(Error::SeedLength)
        );
        assert_eq!(
            derive_key(&[1; 32], Network::Test, [0; 32], 0, 0).err(),
            Some(Error::InvalidReceiver)
        );
        assert_eq!(
            derive_key(&[1; 32], Network::Test, [1; 32], 1 << 31, 0).err(),
            Some(Error::Index)
        );
        assert_eq!(
            derive_key(&[1; 32], Network::Test, [1; 32], 0, 1 << 31).err(),
            Some(Error::Index)
        );
    }
}
