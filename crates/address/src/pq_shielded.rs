//! Long, testnet-only receiver addresses for the experimental PQ shielded format.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hpke::{Deserializable, Kem as KemTrait, kem::MlKem768};
use sha2::{Digest, Sha256};

use crate::{AddressError, Network};

const VERSION: u8 = 1;
const PROFILE_BYTES: usize = 32;
const SPEND_KEY_COMMITMENT_BYTES: usize = 32;
const PUBLIC_KEY_BYTES: usize = 1184;
const PAYLOAD_BYTES: usize = 1 + PROFILE_BYTES + SPEND_KEY_COMMITMENT_BYTES + PUBLIC_KEY_BYTES;
const CHECKSUM_BYTES: usize = 8;
const CHECKSUM_DOMAIN: &[u8] = b"Monario/PQ-shielded-address/v1\0";
const MAX_ENCODED_BYTES: usize = 2048;

fn prefix(network: Network) -> Option<&'static str> {
    match network {
        Network::Test => Some("tpqs1"),
        Network::Regtest => Some("rpqs1"),
        Network::Main => None,
    }
}

/// A testnet shielded receiver with an ML-KEM key and receiver-owned spend commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqShieldedAddress {
    network: Network,
    profile: [u8; PROFILE_BYTES],
    spend_key_commitment: [u8; SPEND_KEY_COMMITMENT_BYTES],
    public_key: Vec<u8>,
}

impl PqShieldedAddress {
    /// Validate the network, profile, spend commitment, and ML-KEM-768 public key.
    pub fn new(
        network: Network,
        profile: [u8; PROFILE_BYTES],
        spend_key_commitment: [u8; SPEND_KEY_COMMITMENT_BYTES],
        public_key: &[u8],
    ) -> Result<Self, AddressError> {
        if prefix(network).is_none() || profile == [0; PROFILE_BYTES] {
            return Err(AddressError::InvalidReceiver);
        }
        if spend_key_commitment == [0; SPEND_KEY_COMMITMENT_BYTES]
            || public_key.len() != PUBLIC_KEY_BYTES
        {
            return Err(AddressError::InvalidReceiver);
        }
        <<MlKem768 as KemTrait>::PublicKey as Deserializable>::from_bytes(public_key)
            .map_err(|_| AddressError::InvalidReceiver)?;
        Ok(Self {
            network,
            profile,
            spend_key_commitment,
            public_key: public_key.to_vec(),
        })
    }

    /// Return the address network.
    pub fn network(&self) -> Network {
        self.network
    }

    /// Return the bound validation profile.
    pub fn profile(&self) -> [u8; PROFILE_BYTES] {
        self.profile
    }

    /// Return the receiver's spend-key commitment.
    pub fn spend_key_commitment(&self) -> [u8; SPEND_KEY_COMMITMENT_BYTES] {
        self.spend_key_commitment
    }

    /// Return the ML-KEM-768 receiver public key bytes.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Encode a canonical checksummed Base64URL address.
    pub fn encode(&self) -> String {
        let mut payload = Vec::with_capacity(PAYLOAD_BYTES + CHECKSUM_BYTES);
        payload.push(VERSION);
        payload.extend_from_slice(&self.profile);
        payload.extend_from_slice(&self.spend_key_commitment);
        payload.extend_from_slice(&self.public_key);
        let checksum = checksum(&payload);
        payload.extend_from_slice(&checksum[..CHECKSUM_BYTES]);
        format!(
            "{}{}",
            prefix(self.network).expect("validated test network"),
            URL_SAFE_NO_PAD.encode(payload)
        )
    }

    /// Decode an address for an explicitly selected non-mainnet network and profile.
    pub fn decode(
        encoded: &str,
        expected_network: Network,
        expected_profile: [u8; PROFILE_BYTES],
    ) -> Result<Self, AddressError> {
        let expected_prefix = prefix(expected_network).ok_or(AddressError::WrongNetwork)?;
        if encoded.len() > MAX_ENCODED_BYTES || !encoded.is_ascii() || expected_profile == [0; 32] {
            return Err(AddressError::Encoding);
        }
        let payload_text = encoded
            .strip_prefix(expected_prefix)
            .ok_or(AddressError::WrongNetwork)?;
        let payload = URL_SAFE_NO_PAD
            .decode(payload_text)
            .map_err(|_| AddressError::Encoding)?;
        if URL_SAFE_NO_PAD.encode(&payload) != payload_text
            || payload.len() != PAYLOAD_BYTES + CHECKSUM_BYTES
        {
            return Err(AddressError::Encoding);
        }
        let (body, supplied_checksum) = payload.split_at(PAYLOAD_BYTES);
        if checksum(body)[..CHECKSUM_BYTES] != *supplied_checksum || body[0] != VERSION {
            return Err(AddressError::Encoding);
        }
        let profile: [u8; PROFILE_BYTES] = body[1..1 + PROFILE_BYTES]
            .try_into()
            .map_err(|_| AddressError::Encoding)?;
        if profile != expected_profile {
            return Err(AddressError::InvalidReceiver);
        }
        let commitment_start = 1 + PROFILE_BYTES;
        let spend_key_commitment = body
            [commitment_start..commitment_start + SPEND_KEY_COMMITMENT_BYTES]
            .try_into()
            .map_err(|_| AddressError::Encoding)?;
        Self::new(
            expected_network,
            profile,
            spend_key_commitment,
            &body[commitment_start + SPEND_KEY_COMMITMENT_BYTES..],
        )
    }
}

fn checksum(payload: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(CHECKSUM_DOMAIN);
    hash.update(payload);
    hash.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpke::Serializable;

    #[test]
    fn long_address_round_trip_binds_profile_network_and_mlkem_key() {
        let (_, public) = MlKem768::gen_keypair();
        let public_key = public.to_bytes().to_vec();
        let profile = [0x51; 32];
        let spend_key_commitment = [0x42; 32];
        let address =
            PqShieldedAddress::new(Network::Test, profile, spend_key_commitment, &public_key)
                .unwrap();
        let encoded = address.encode();
        assert_eq!(encoded.len(), 1681);
        assert!(encoded.len() < MAX_ENCODED_BYTES);
        assert_eq!(
            PqShieldedAddress::decode(&encoded, Network::Test, profile).unwrap(),
            address
        );
        assert_eq!(
            PqShieldedAddress::decode(&encoded, Network::Regtest, profile),
            Err(AddressError::WrongNetwork)
        );
        assert_eq!(
            PqShieldedAddress::decode(&encoded, Network::Test, [0x52; 32]),
            Err(AddressError::InvalidReceiver)
        );
        assert!(matches!(
            PqShieldedAddress::new(Network::Main, profile, spend_key_commitment, &public_key),
            Err(AddressError::InvalidReceiver)
        ));

        let mut tampered = encoded.into_bytes();
        let index = tampered.len() / 2;
        tampered[index] = if tampered[index] == b'A' { b'B' } else { b'A' };
        assert_eq!(
            PqShieldedAddress::decode(
                core::str::from_utf8(&tampered).unwrap(),
                Network::Test,
                profile,
            ),
            Err(AddressError::Encoding)
        );
    }
}
