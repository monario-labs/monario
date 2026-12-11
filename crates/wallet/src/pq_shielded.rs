//! Testnet-only ML-KEM receiver derivation and encrypted note recovery.

use hpke::{
    Deserializable, Kem as KemTrait, OpModeR, Serializable, aead::ChaCha20Poly1305,
    kdf::KdfShake128, kem::MlKem768,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{Error, Network, Scope, Seed, prf};

const KEY_DOMAIN: &[u8] = b"Monario/PQ-shielded-wallet-key/v1\0";
const NOTE_INFO: &[u8] = b"Monario/testnet/pq-note-encryption/v1";
const KEY_HASH_DOMAIN: [u8; 4] = *b"MNK1";
const NOTE_DOMAIN: [u8; 4] = *b"MNN1";
const NOTE_BYTES: usize = 72;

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
        Ok(PqShieldedTestnetKey {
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
        let note = decode_note(&plaintext, self.profile)?;
        if note.commitment() != *commitment {
            return Err(Error::Crypto);
        }
        Ok(note)
    }
}

/// A decrypted experimental note opening with zeroizing secret fields.
pub struct PqShieldedNote {
    profile: [u8; 32],
    amount: u64,
    spend_secret: Zeroizing<[u8; 32]>,
    rho: Zeroizing<[u8; 32]>,
}

impl PqShieldedNote {
    /// Return the note amount in atoms.
    pub fn amount(&self) -> u64 {
        self.amount
    }

    /// Borrow the note's spend secret for the shielded transaction builder.
    pub fn spend_secret(&self) -> &[u8; 32] {
        &self.spend_secret
    }

    /// Borrow the note's rho for nullifier and commitment construction.
    pub fn rho(&self) -> &[u8; 32] {
        &self.rho
    }

    /// Recompute the commitment checked during decryption.
    pub fn commitment(&self) -> [u8; 32] {
        note_commitment(&self.profile, self.amount, &self.spend_secret, &self.rho)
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
    spend_secret: &[u8; 32],
    rho: &[u8; 32],
) -> [u8; 32] {
    let mut key_hash = Sha256::new();
    key_hash.update(KEY_HASH_DOMAIN);
    key_hash.update(spend_secret);
    let mut commitment = Sha256::new();
    commitment.update(NOTE_DOMAIN);
    commitment.update(profile);
    commitment.update(amount.to_be_bytes());
    commitment.update(key_hash.finalize());
    commitment.update(rho);
    commitment.finalize().into()
}

fn decode_note(bytes: &[u8], profile: [u8; 32]) -> Result<PqShieldedNote, Error> {
    if bytes.len() != NOTE_BYTES {
        return Err(Error::Crypto);
    }
    let amount = u64::from_be_bytes(bytes[..8].try_into().map_err(|_| Error::Crypto)?);
    let spend_secret = Zeroizing::new(bytes[8..40].try_into().map_err(|_| Error::Crypto)?);
    let rho = Zeroizing::new(bytes[40..72].try_into().map_err(|_| Error::Crypto)?);
    Ok(PqShieldedNote {
        profile,
        amount,
        spend_secret,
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
        let spend_secret = [0x43; 32];
        let rho = [0x65; 32];
        let commitment = note_commitment(&profile, amount, &spend_secret, &rho);
        assert_ne!(
            commitment,
            note_commitment(&[0x52; 32], amount, &spend_secret, &rho)
        );
        let mut plaintext = Zeroizing::new([0; NOTE_BYTES]);
        plaintext[..8].copy_from_slice(&amount.to_be_bytes());
        plaintext[8..40].copy_from_slice(&spend_secret);
        plaintext[40..].copy_from_slice(&rho);
        let (encapsulated_key, ciphertext) = seal_note(&key, 9, &commitment, plaintext.as_slice());

        let note = key
            .open_note(9, &commitment, &encapsulated_key, &ciphertext)
            .unwrap();
        assert_eq!(note.amount(), amount);
        assert_eq!(note.spend_secret(), &spend_secret);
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
}
