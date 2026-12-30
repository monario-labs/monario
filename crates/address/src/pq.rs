//! Versioned Bech32m addresses for the isolated post-quantum transparent prototype.
use crate::{AddressError, Network};
use bech32::{Bech32m, Hrp, primitives::decode::CheckedHrpstring};
use sha2::{Digest, Sha384};

const VERSION: u8 = 2;
const HASH_BYTES: usize = 48;
const PAYLOAD_BYTES: usize = 1 + HASH_BYTES + HASH_BYTES;
/// Maximum length of the version-2 PQ Bech32m address encoding.
pub const MAX_PQ_ADDRESS_LEN: usize = 180;
const PROFILE_TAG_DOMAIN: &[u8] = b"Monario/PQ-wallet-profile-tag/v2\0";

fn hrp(network: Network) -> Hrp {
    let value = match network {
        Network::Main => "mpq",
        Network::Test => "tpq",
        Network::Regtest => "rpq",
    };
    Hrp::parse(value).expect("fixed valid lowercase HRP")
}

/// A testnet/regtest profile-bound transparent receiver for the isolated PQ address prototype.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqAddress {
    network: Network,
    profile_tag: [u8; HASH_BYTES],
    key_commitment: [u8; HASH_BYTES],
}

impl PqAddress {
    /// Bind a nonzero receiver key commitment to one network and validation profile.
    pub fn new(
        network: Network,
        profile: [u8; 32],
        key_commitment: [u8; HASH_BYTES],
    ) -> Result<Self, AddressError> {
        if network == Network::Main || profile == [0; 32] || key_commitment == [0; HASH_BYTES] {
            return Err(AddressError::InvalidReceiver);
        }
        Ok(Self {
            network,
            profile_tag: profile_tag(profile),
            key_commitment,
        })
    }

    /// Return the receiver's committed public-key digest.
    pub fn key_commitment(self) -> [u8; HASH_BYTES] {
        self.key_commitment
    }

    /// Return the selected network namespace.
    pub fn network(self) -> Network {
        self.network
    }

    /// Encode the versioned profile tag and key commitment with Bech32m.
    pub fn encode(self) -> String {
        let mut payload = [0; PAYLOAD_BYTES];
        payload[0] = VERSION;
        payload[1..1 + HASH_BYTES].copy_from_slice(&self.profile_tag);
        payload[1 + HASH_BYTES..].copy_from_slice(&self.key_commitment);
        bech32::encode::<Bech32m>(hrp(self.network), &payload)
            .expect("fixed bounded address payload")
    }

    /// Decode only for the explicitly selected network and full validation profile.
    pub fn decode(
        encoded: &str,
        expected_network: Network,
        expected_profile: [u8; 32],
    ) -> Result<Self, AddressError> {
        if expected_network == Network::Main {
            return Err(AddressError::InvalidReceiver);
        }
        if encoded.is_empty() || encoded.len() > MAX_PQ_ADDRESS_LEN || !encoded.is_ascii() {
            return Err(AddressError::Encoding);
        }
        let checked =
            CheckedHrpstring::new::<Bech32m>(encoded).map_err(|_| AddressError::Encoding)?;
        checked
            .validate_segwit_padding()
            .map_err(|_| AddressError::Encoding)?;
        if checked.hrp() != hrp(expected_network) || expected_profile == [0; 32] {
            return Err(AddressError::InvalidReceiver);
        }
        if checked.byte_iter().len() != PAYLOAD_BYTES {
            return Err(AddressError::Encoding);
        }
        let mut payload = [0; PAYLOAD_BYTES];
        for (out, byte) in payload.iter_mut().zip(checked.byte_iter()) {
            *out = byte;
        }
        if payload[0] != VERSION
            || payload[1..1 + HASH_BYTES] != profile_tag(expected_profile)
            || payload[1 + HASH_BYTES..] == [0; HASH_BYTES]
        {
            return Err(AddressError::InvalidReceiver);
        }
        Ok(Self {
            network: expected_network,
            profile_tag: payload[1..1 + HASH_BYTES]
                .try_into()
                .map_err(|_| AddressError::Encoding)?,
            key_commitment: payload[1 + HASH_BYTES..]
                .try_into()
                .map_err(|_| AddressError::Encoding)?,
        })
    }
}

fn profile_tag(profile: [u8; 32]) -> [u8; HASH_BYTES] {
    let mut hash = Sha384::new();
    hash.update(PROFILE_TAG_DOMAIN);
    hash.update(profile);
    hash.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versioned_address_vector_round_trips_for_explicit_profile() {
        let address = PqAddress::new(Network::Test, [0x51; 32], [0x61; HASH_BYTES]).unwrap();
        let encoded = address.encode();
        assert_eq!(
            encoded,
            "tpq1qt64sg4jktpgp3vjggl4wj469exw0zsmumlszj4eyd07tj9p6sh4aajgqgdw5yyl33y42eu6xakar2rpv9skzctpv9skzctpv9skzctpv9skzctpv9skzctpv9skzctpv9skzctpv9skzctpv9skzctpv9ss0a4kky"
        );
        assert!(encoded.len() <= MAX_PQ_ADDRESS_LEN);
        assert_eq!(
            PqAddress::decode(&encoded, Network::Test, [0x51; 32]),
            Ok(address)
        );
    }

    #[test]
    fn rejects_wrong_network_profile_and_modified_address() {
        let address = PqAddress::new(Network::Test, [0x51; 32], [0x61; HASH_BYTES]).unwrap();
        let encoded = address.encode();
        assert_eq!(
            PqAddress::decode(&encoded, Network::Main, [0x51; 32]),
            Err(AddressError::InvalidReceiver)
        );
        assert_eq!(
            PqAddress::decode(&encoded, Network::Test, [0x52; 32]),
            Err(AddressError::InvalidReceiver)
        );
        let mut altered = encoded.into_bytes();
        altered[10] = if altered[10] == b'q' { b'p' } else { b'q' };
        assert!(
            PqAddress::decode(
                core::str::from_utf8(&altered).unwrap(),
                Network::Test,
                [0x51; 32],
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_zero_profile_and_identity_commitment() {
        assert_eq!(
            PqAddress::new(Network::Test, [0; 32], [0x61; HASH_BYTES]),
            Err(AddressError::InvalidReceiver)
        );
        assert_eq!(
            PqAddress::new(Network::Test, [0x51; 32], [0; HASH_BYTES]),
            Err(AddressError::InvalidReceiver)
        );
    }

    #[test]
    fn experimental_pq_address_cannot_be_constructed_for_mainnet() {
        assert_eq!(
            PqAddress::new(Network::Main, [0x51; 32], [0x61; HASH_BYTES]),
            Err(AddressError::InvalidReceiver)
        );
        let encoded = PqAddress {
            network: Network::Main,
            profile_tag: profile_tag([0x51; 32]),
            key_commitment: [0x61; HASH_BYTES],
        }
        .encode();
        assert_eq!(
            PqAddress::decode(&encoded, Network::Main, [0x51; 32]),
            Err(AddressError::InvalidReceiver)
        );
    }
}
