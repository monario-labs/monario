//! Isolated deterministic transparent-key derivation prototype.
use hmac::{Hmac, Mac, digest::KeyInit};
use ml_dsa::{ExpandedSigningKey, MlDsa65};
pub use monario_address::Network;
use monario_address::pq::PqAddress;
use sha2_11::Sha512;
use zeroize::{Zeroize, Zeroizing};

const KEY_DERIVATION_DOMAIN: &[u8] = b"Monario/PQ-wallet-key/v1\0";

fn network_code(network: Network) -> u8 {
    match network {
        Network::Main => 0,
        Network::Test => 1,
        Network::Regtest => 2,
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
    mac.update(&[network_code(network)]);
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
    let address =
        PqAddress::new(network, profile, key_commitment).map_err(|_| Error::InvalidReceiver)?;
    Ok(DerivedKey {
        signing_key,
        address,
    })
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
            "tpq1qt64sg4jktpgp3vjggl4wj469exw0zsmumlszj4eyd07tj9p6sh4aajgqgdw5yyl33y42eu6xakar2zll4lgsep8g8csgx3qyqwff620q6dm52uuv39pel7nfj2y9ged8tj89n0devqsnz8dfyz793r2g49sqrgxkw"
        );
        let repeated = derive_key(&seed, Network::Test, profile, 3, 7).unwrap();
        assert_eq!(first.address(), repeated.address());
        assert_eq!(
            first.signing_key().verifying_key().encode(),
            repeated.signing_key().verifying_key().encode()
        );
        for (network, other_profile, account, index) in [
            (Network::Regtest, profile, 3, 7),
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
        assert!(encoded.len() <= monario_address::pq::MAX_PQ_ADDRESS_LEN);
        assert_eq!(
            PqAddress::decode(&encoded, Network::Test, [0x63; 32]),
            Ok(address)
        );
        assert_eq!(
            PqAddress::decode(&encoded, Network::Main, [0x63; 32]),
            Err(monario_address::AddressError::InvalidReceiver)
        );
        assert_eq!(
            PqAddress::decode(&encoded, Network::Test, [0x64; 32]),
            Err(monario_address::AddressError::InvalidReceiver)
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
