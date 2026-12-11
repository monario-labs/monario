//! Isolated HPKE note-encryption experiment; not a wallet or consensus format.

use std::{error::Error, fmt};

use hpke::{
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305,
    kdf::KdfShake128, kem::MlKem768,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const INFO: &[u8] = b"Monario/testnet/pq-note-encryption/v1";
const NOTE_DOMAIN: [u8; 4] = *b"MNN1";
const SPEND_KEY_DOMAIN: [u8; 4] = *b"MNK1";
const NOTE_BYTES: usize = 40;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteOpening {
    pub amount: u64,
    pub rho: [u8; 32],
}

#[derive(Debug)]
pub enum NoteDecryptError {
    Hpke(hpke::HpkeError),
    InvalidEncoding,
    CommitmentMismatch,
}

impl fmt::Display for NoteDecryptError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hpke(error) => write!(formatter, "HPKE note decryption failed: {error:?}"),
            Self::InvalidEncoding => formatter.write_str("invalid experimental note encoding"),
            Self::CommitmentMismatch => {
                formatter.write_str("decrypted note does not match its commitment")
            }
        }
    }
}

impl Error for NoteDecryptError {}

impl From<hpke::HpkeError> for NoteDecryptError {
    fn from(error: hpke::HpkeError) -> Self {
        Self::Hpke(error)
    }
}

pub struct ReceiverKey {
    private: <MlKem768 as KemTrait>::PrivateKey,
    public: <MlKem768 as KemTrait>::PublicKey,
    spend_secret: Zeroizing<[u8; 32]>,
}

impl ReceiverKey {
    pub fn generate() -> Result<Self, getrandom::Error> {
        let (private, public) = MlKem768::gen_keypair();
        let mut spend_secret = Zeroizing::new([0; 32]);
        getrandom::fill(spend_secret.as_mut())?;
        Ok(Self {
            private,
            public,
            spend_secret,
        })
    }

    pub fn public_bytes(&self) -> Vec<u8> {
        self.public.to_bytes().to_vec()
    }

    pub fn spend_key_commitment(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(SPEND_KEY_DOMAIN);
        hash.update(self.spend_secret.as_ref());
        hash.finalize().into()
    }

    /// Exposes the preimage only so the isolated proof demo can build a spend witness.
    pub fn spend_secret_for_prototype_witness(&self) -> &[u8; 32] {
        &self.spend_secret
    }
}

pub struct EncryptedNote {
    pub encapsulated_key: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

pub fn note_commitment(
    profile_id: &[u8; 32],
    spend_key_commitment: &[u8; 32],
    note: &NoteOpening,
) -> [u8; 32] {
    let mut commitment = Sha256::new();
    commitment.update(NOTE_DOMAIN);
    commitment.update(profile_id);
    commitment.update(note.amount.to_be_bytes());
    commitment.update(spend_key_commitment);
    commitment.update(note.rho);
    commitment.finalize().into()
}

fn encode_note(note: &NoteOpening) -> [u8; NOTE_BYTES] {
    let mut bytes = [0; NOTE_BYTES];
    bytes[..8].copy_from_slice(&note.amount.to_be_bytes());
    bytes[8..].copy_from_slice(&note.rho);
    bytes
}

fn decode_note(bytes: &[u8]) -> Result<NoteOpening, NoteDecryptError> {
    if bytes.len() != NOTE_BYTES {
        return Err(NoteDecryptError::InvalidEncoding);
    }
    Ok(NoteOpening {
        amount: u64::from_be_bytes(
            bytes[..8]
                .try_into()
                .map_err(|_| NoteDecryptError::InvalidEncoding)?,
        ),
        rho: bytes[8..]
            .try_into()
            .map_err(|_| NoteDecryptError::InvalidEncoding)?,
    })
}

pub fn encrypt_note(
    receiver_public: &[u8],
    profile_id: &[u8; 32],
    output_index: u32,
    spend_key_commitment: &[u8; 32],
    note: &NoteOpening,
) -> Result<([u8; 32], EncryptedNote), hpke::HpkeError> {
    let commitment = note_commitment(profile_id, spend_key_commitment, note);
    let encrypted = encrypt(
        receiver_public,
        profile_id,
        output_index,
        &commitment,
        &encode_note(note),
    )?;
    Ok((commitment, encrypted))
}

pub fn decrypt_note(
    receiver: &ReceiverKey,
    profile_id: &[u8; 32],
    output_index: u32,
    spend_key_commitment: &[u8; 32],
    commitment: &[u8; 32],
    encrypted: &EncryptedNote,
) -> Result<NoteOpening, NoteDecryptError> {
    let plaintext = decrypt(receiver, profile_id, output_index, commitment, encrypted)?;
    let note = decode_note(&plaintext)?;
    if note_commitment(profile_id, spend_key_commitment, &note) != *commitment {
        return Err(NoteDecryptError::CommitmentMismatch);
    }
    Ok(note)
}

pub fn encrypt(
    receiver_public: &[u8],
    profile_id: &[u8; 32],
    output_index: u32,
    commitment: &[u8; 32],
    plaintext: &[u8],
) -> Result<EncryptedNote, hpke::HpkeError> {
    let public =
        <<MlKem768 as KemTrait>::PublicKey as Deserializable>::from_bytes(receiver_public)?;
    let mut aad = Vec::with_capacity(68);
    aad.extend_from_slice(profile_id);
    aad.extend_from_slice(&output_index.to_be_bytes());
    aad.extend_from_slice(commitment);
    let (enc, ciphertext) = hpke::single_shot_seal::<ChaCha20Poly1305, KdfShake128, MlKem768>(
        &OpModeS::Base,
        &public,
        INFO,
        plaintext,
        &aad,
    )?;
    Ok(EncryptedNote {
        encapsulated_key: enc.to_bytes().to_vec(),
        ciphertext,
    })
}

pub fn decrypt(
    receiver: &ReceiverKey,
    profile_id: &[u8; 32],
    output_index: u32,
    commitment: &[u8; 32],
    encrypted: &EncryptedNote,
) -> Result<Vec<u8>, hpke::HpkeError> {
    let enc = <<MlKem768 as KemTrait>::EncappedKey as Deserializable>::from_bytes(
        &encrypted.encapsulated_key,
    )?;
    let mut aad = Vec::with_capacity(68);
    aad.extend_from_slice(profile_id);
    aad.extend_from_slice(&output_index.to_be_bytes());
    aad.extend_from_slice(commitment);
    hpke::single_shot_open::<ChaCha20Poly1305, KdfShake128, MlKem768>(
        &OpModeR::Base,
        &receiver.private,
        &enc,
        INFO,
        &encrypted.ciphertext,
        &aad,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_note_round_trip_and_context_binding() {
        let receiver = ReceiverKey::generate().unwrap();
        let profile = [0x21; 32];
        let commitment = [0x34; 32];
        let plaintext = b"experimental note: amount=42, rho=example";
        let encrypted = encrypt(
            &receiver.public_bytes(),
            &profile,
            7,
            &commitment,
            plaintext,
        )
        .unwrap();

        assert_eq!(
            decrypt(&receiver, &profile, 7, &commitment, &encrypted).unwrap(),
            plaintext
        );
        assert!(decrypt(&receiver, &[0x22; 32], 7, &commitment, &encrypted).is_err());
        assert!(decrypt(&receiver, &profile, 8, &commitment, &encrypted).is_err());
        assert!(decrypt(&receiver, &profile, 7, &[0x35; 32], &encrypted).is_err());

        let other_receiver = ReceiverKey::generate().unwrap();
        assert!(decrypt(&other_receiver, &profile, 7, &commitment, &encrypted).is_err());

        let mut tampered = EncryptedNote {
            encapsulated_key: encrypted.encapsulated_key.clone(),
            ciphertext: encrypted.ciphertext.clone(),
        };
        tampered.ciphertext[0] ^= 1;
        assert!(decrypt(&receiver, &profile, 7, &commitment, &tampered).is_err());
    }

    #[test]
    fn note_recovery_checks_the_proof_commitment_opening() {
        let receiver = ReceiverKey::generate().unwrap();
        let profile = [0x21; 32];
        let spend_key_commitment = receiver.spend_key_commitment();
        let note = NoteOpening {
            amount: 42,
            rho: [0x65; 32],
        };
        let (commitment, encrypted) = encrypt_note(
            &receiver.public_bytes(),
            &profile,
            1,
            &spend_key_commitment,
            &note,
        )
        .unwrap();

        assert_ne!(
            commitment,
            note_commitment(&[0x22; 32], &spend_key_commitment, &note)
        );
        assert_eq!(
            decrypt_note(
                &receiver,
                &profile,
                1,
                &spend_key_commitment,
                &commitment,
                &encrypted
            )
            .unwrap(),
            note
        );
        assert!(
            decrypt_note(
                &receiver,
                &[0x22; 32],
                1,
                &spend_key_commitment,
                &commitment,
                &encrypted
            )
            .is_err()
        );
        assert!(
            decrypt_note(&receiver, &profile, 1, &[0x77; 32], &commitment, &encrypted).is_err()
        );
    }

    #[test]
    fn receiver_spend_commitment_is_derived_from_receiver_secret() {
        let receiver = ReceiverKey::generate().unwrap();
        let mut hash = Sha256::new();
        hash.update(SPEND_KEY_DOMAIN);
        hash.update(receiver.spend_secret.as_ref());
        assert_eq!(
            receiver.spend_key_commitment(),
            <[u8; 32]>::from(hash.finalize())
        );
    }
}
