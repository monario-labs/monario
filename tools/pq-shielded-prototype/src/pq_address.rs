//! Isolated long-form address carrying an ML-KEM-768 receiver key.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hpke::{Deserializable, Kem as KemTrait, kem::MlKem768};
use sha2::{Digest, Sha256};

const VERSION: u8 = 1;
const PROFILE_BYTES: usize = 32;
const PUBLIC_KEY_BYTES: usize = 1184;
const CHECKSUM_BYTES: usize = 8;
const SPEND_KEY_COMMITMENT_BYTES: usize = 32;
const PAYLOAD_BYTES: usize = 1 + PROFILE_BYTES + SPEND_KEY_COMMITMENT_BYTES + PUBLIC_KEY_BYTES;
const CHECKSUM_DOMAIN: &[u8] = b"Monario/PQ-shielded-address/v1\0";
const MAX_ENCODED_BYTES: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Test,
    Regtest,
}

impl Network {
    fn prefix(self) -> &'static str {
        match self {
            Self::Test => "tpqs1",
            Self::Regtest => "rpqs1",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddressError {
    Encoding,
    WrongNetwork,
    WrongProfile,
    InvalidProfile,
    InvalidSpendKeyCommitment,
    InvalidPublicKey,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqShieldedAddress {
    network: Network,
    profile: [u8; PROFILE_BYTES],
    spend_key_commitment: [u8; SPEND_KEY_COMMITMENT_BYTES],
    public_key: Vec<u8>,
}

impl PqShieldedAddress {
    pub fn new(
        network: Network,
        profile: [u8; PROFILE_BYTES],
        spend_key_commitment: [u8; SPEND_KEY_COMMITMENT_BYTES],
        public_key: &[u8],
    ) -> Result<Self, AddressError> {
        if profile == [0; PROFILE_BYTES] {
            return Err(AddressError::InvalidProfile);
        }
        if spend_key_commitment == [0; SPEND_KEY_COMMITMENT_BYTES] {
            return Err(AddressError::InvalidSpendKeyCommitment);
        }
        if public_key.len() != PUBLIC_KEY_BYTES {
            return Err(AddressError::InvalidPublicKey);
        }
        <<MlKem768 as KemTrait>::PublicKey as Deserializable>::from_bytes(public_key)
            .map_err(|_| AddressError::InvalidPublicKey)?;
        Ok(Self {
            network,
            profile,
            spend_key_commitment,
            public_key: public_key.to_vec(),
        })
    }

    pub fn network(&self) -> Network {
        self.network
    }

    pub fn profile(&self) -> [u8; PROFILE_BYTES] {
        self.profile
    }

    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    pub fn spend_key_commitment(&self) -> [u8; SPEND_KEY_COMMITMENT_BYTES] {
        self.spend_key_commitment
    }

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
            self.network.prefix(),
            URL_SAFE_NO_PAD.encode(payload)
        )
    }

    pub fn decode(
        encoded: &str,
        expected_network: Network,
        expected_profile: [u8; PROFILE_BYTES],
    ) -> Result<Self, AddressError> {
        if encoded.len() > MAX_ENCODED_BYTES || !encoded.is_ascii() {
            return Err(AddressError::Encoding);
        }
        let (network, payload_text) = [Network::Test, Network::Regtest]
            .into_iter()
            .find_map(|network| {
                encoded
                    .strip_prefix(network.prefix())
                    .map(|rest| (network, rest))
            })
            .ok_or(AddressError::Encoding)?;
        if network != expected_network {
            return Err(AddressError::WrongNetwork);
        }
        let payload = URL_SAFE_NO_PAD
            .decode(payload_text)
            .map_err(|_| AddressError::Encoding)?;
        if URL_SAFE_NO_PAD.encode(&payload) != payload_text
            || payload.len() != PAYLOAD_BYTES + CHECKSUM_BYTES
        {
            return Err(AddressError::Encoding);
        }
        let (body, supplied_checksum) = payload.split_at(PAYLOAD_BYTES);
        if checksum(body)[..CHECKSUM_BYTES] != *supplied_checksum {
            return Err(AddressError::Encoding);
        }
        if body[0] != VERSION {
            return Err(AddressError::Encoding);
        }
        let profile: [u8; PROFILE_BYTES] = body[1..1 + PROFILE_BYTES]
            .try_into()
            .map_err(|_| AddressError::Encoding)?;
        if profile != expected_profile {
            return Err(AddressError::WrongProfile);
        }
        let key_offset = 1 + PROFILE_BYTES;
        let spend_key_commitment: [u8; SPEND_KEY_COMMITMENT_BYTES] = body
            [key_offset..key_offset + SPEND_KEY_COMMITMENT_BYTES]
            .try_into()
            .map_err(|_| AddressError::Encoding)?;
        Self::new(
            network,
            profile,
            spend_key_commitment,
            &body[key_offset + SPEND_KEY_COMMITMENT_BYTES..],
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
    fn long_address_round_trip_binds_network_profile_and_valid_key() {
        let (_, public) = MlKem768::gen_keypair();
        let key = public.to_bytes().to_vec();
        let profile = [0x51; PROFILE_BYTES];
        let spend_key_commitment = [0x42; 32];
        let address =
            PqShieldedAddress::new(Network::Test, profile, spend_key_commitment, &key).unwrap();
        let encoded = address.encode();

        assert!(encoded.len() > 90);
        assert_eq!(encoded.len(), 1681);
        assert!(encoded.len() < MAX_ENCODED_BYTES);
        let decoded = PqShieldedAddress::decode(&encoded, Network::Test, profile).unwrap();
        assert_eq!(decoded, address);
        assert_eq!(decoded.network(), Network::Test);
        assert_eq!(decoded.profile(), profile);
        assert_eq!(decoded.spend_key_commitment(), spend_key_commitment);
        assert_eq!(decoded.public_key(), key);
        assert_eq!(
            PqShieldedAddress::decode(&encoded, Network::Regtest, profile),
            Err(AddressError::WrongNetwork)
        );
        assert_eq!(
            PqShieldedAddress::decode(&encoded, Network::Test, [0x52; PROFILE_BYTES]),
            Err(AddressError::WrongProfile)
        );

        let mut changed = encoded.into_bytes();
        let index = changed.len() / 2;
        changed[index] = if changed[index] == b'A' { b'B' } else { b'A' };
        assert_eq!(
            PqShieldedAddress::decode(
                std::str::from_utf8(&changed).unwrap(),
                Network::Test,
                profile,
            ),
            Err(AddressError::Encoding)
        );
    }

    #[test]
    fn rejects_wrong_length_or_invalid_mlkem_public_key() {
        let (_, public) = MlKem768::gen_keypair();
        let key = public.to_bytes().to_vec();
        assert_eq!(
            PqShieldedAddress::new(Network::Test, [0; PROFILE_BYTES], [1; 32], &key),
            Err(AddressError::InvalidProfile)
        );
        assert_eq!(
            PqShieldedAddress::new(Network::Test, [1; PROFILE_BYTES], [0; 32], &key),
            Err(AddressError::InvalidSpendKeyCommitment)
        );
        assert_eq!(
            PqShieldedAddress::new(Network::Test, [1; PROFILE_BYTES], [1; 32], &[0; 32]),
            Err(AddressError::InvalidPublicKey)
        );
    }
}
