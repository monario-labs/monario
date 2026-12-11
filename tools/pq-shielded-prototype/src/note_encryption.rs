//! Isolated HPKE note-encryption experiment; not a wallet or consensus format.

use std::{error::Error, fmt};

use hpke::{
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305,
    kdf::KdfShake128, kem::MlKem768,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const INFO: &[u8] = b"Monario/testnet/pq-note-encryption/v1";
const OUTGOING_INFO: &[u8] = b"Monario/testnet/pq-outgoing-note-encryption/v1";
const NOTE_DOMAIN: [u8; 4] = *b"MNN1";
const SPEND_KEY_DOMAIN: [u8; 4] = *b"MNK1";
const NOTE_BYTES: usize = 40;
const OUTGOING_NOTE_BYTES: usize = NOTE_BYTES + 32;
const ENCRYPTED_OUTPUT_VERSION: u8 = 1;
const MLKEM768_ENCAPSULATION_BYTES: usize = 1088;
const RECIPIENT_CIPHERTEXT_BYTES: usize = NOTE_BYTES + 16;
const OUTGOING_CIPHERTEXT_BYTES: usize = OUTGOING_NOTE_BYTES + 16;
const ENCRYPTED_OUTPUT_BYTES: usize = 1
    + 32
    + MLKEM768_ENCAPSULATION_BYTES
    + RECIPIENT_CIPHERTEXT_BYTES
    + MLKEM768_ENCAPSULATION_BYTES
    + OUTGOING_CIPHERTEXT_BYTES;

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

/// Experimental sender recovery key; distinct from receiver encryption and spend keys.
pub struct OutgoingViewKey {
    private: <MlKem768 as KemTrait>::PrivateKey,
    public: <MlKem768 as KemTrait>::PublicKey,
}

impl OutgoingViewKey {
    pub fn generate() -> Self {
        let (private, public) = MlKem768::gen_keypair();
        Self { private, public }
    }

    pub fn public_bytes(&self) -> Vec<u8> {
        self.public.to_bytes().to_vec()
    }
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

pub struct OutgoingNoteCiphertext {
    pub encapsulated_key: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

pub struct EncryptedOutput {
    pub commitment: [u8; 32],
    pub recipient_ciphertext: EncryptedNote,
    pub outgoing_ciphertext: OutgoingNoteCiphertext,
}

impl EncryptedOutput {
    /// Encode one fixed-width, versioned experimental encrypted output.
    pub fn encode(&self) -> Vec<u8> {
        let mut encoded = Vec::with_capacity(ENCRYPTED_OUTPUT_BYTES);
        encoded.push(ENCRYPTED_OUTPUT_VERSION);
        encoded.extend_from_slice(&self.commitment);
        encoded.extend_from_slice(&self.recipient_ciphertext.encapsulated_key);
        encoded.extend_from_slice(&self.recipient_ciphertext.ciphertext);
        encoded.extend_from_slice(&self.outgoing_ciphertext.encapsulated_key);
        encoded.extend_from_slice(&self.outgoing_ciphertext.ciphertext);
        encoded
    }

    /// Decode an exact-width output, rejecting unsupported versions and malformed framing.
    pub fn decode(encoded: &[u8]) -> Result<Self, NoteDecryptError> {
        if encoded.len() != ENCRYPTED_OUTPUT_BYTES || encoded[0] != ENCRYPTED_OUTPUT_VERSION {
            return Err(NoteDecryptError::InvalidEncoding);
        }
        let mut offset = 1;
        let commitment = encoded[offset..offset + 32]
            .try_into()
            .map_err(|_| NoteDecryptError::InvalidEncoding)?;
        offset += 32;
        let recipient_encapsulation = &encoded[offset..offset + MLKEM768_ENCAPSULATION_BYTES];
        <<MlKem768 as KemTrait>::EncappedKey as Deserializable>::from_bytes(
            recipient_encapsulation,
        )
        .map_err(|_| NoteDecryptError::InvalidEncoding)?;
        offset += MLKEM768_ENCAPSULATION_BYTES;
        let recipient_ciphertext = encoded[offset..offset + RECIPIENT_CIPHERTEXT_BYTES].to_vec();
        offset += RECIPIENT_CIPHERTEXT_BYTES;
        let outgoing_encapsulation = &encoded[offset..offset + MLKEM768_ENCAPSULATION_BYTES];
        <<MlKem768 as KemTrait>::EncappedKey as Deserializable>::from_bytes(outgoing_encapsulation)
            .map_err(|_| NoteDecryptError::InvalidEncoding)?;
        offset += MLKEM768_ENCAPSULATION_BYTES;
        let outgoing_ciphertext = encoded[offset..offset + OUTGOING_CIPHERTEXT_BYTES].to_vec();
        let decoded = Self {
            commitment,
            recipient_ciphertext: EncryptedNote {
                encapsulated_key: recipient_encapsulation.to_vec(),
                ciphertext: recipient_ciphertext,
            },
            outgoing_ciphertext: OutgoingNoteCiphertext {
                encapsulated_key: outgoing_encapsulation.to_vec(),
                ciphertext: outgoing_ciphertext,
            },
        };
        if decoded.encode() != encoded {
            return Err(NoteDecryptError::InvalidEncoding);
        }
        Ok(decoded)
    }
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

pub fn encrypt_outgoing_note(
    outgoing_public: &[u8],
    profile_id: &[u8; 32],
    output_index: u32,
    commitment: &[u8; 32],
    spend_key_commitment: &[u8; 32],
    note: &NoteOpening,
) -> Result<OutgoingNoteCiphertext, hpke::HpkeError> {
    let public =
        <<MlKem768 as KemTrait>::PublicKey as Deserializable>::from_bytes(outgoing_public)?;
    let mut plaintext = [0; OUTGOING_NOTE_BYTES];
    plaintext[..NOTE_BYTES].copy_from_slice(&encode_note(note));
    plaintext[NOTE_BYTES..].copy_from_slice(spend_key_commitment);
    let aad = associated_data(profile_id, output_index, commitment);
    let (enc, ciphertext) = hpke::single_shot_seal::<ChaCha20Poly1305, KdfShake128, MlKem768>(
        &OpModeS::Base,
        &public,
        OUTGOING_INFO,
        &plaintext,
        &aad,
    )?;
    Ok(OutgoingNoteCiphertext {
        encapsulated_key: enc.to_bytes().to_vec(),
        ciphertext,
    })
}

pub fn decrypt_outgoing_note(
    outgoing: &OutgoingViewKey,
    profile_id: &[u8; 32],
    output_index: u32,
    commitment: &[u8; 32],
    encrypted: &OutgoingNoteCiphertext,
) -> Result<(NoteOpening, [u8; 32]), NoteDecryptError> {
    let enc = <<MlKem768 as KemTrait>::EncappedKey as Deserializable>::from_bytes(
        &encrypted.encapsulated_key,
    )?;
    let aad = associated_data(profile_id, output_index, commitment);
    let plaintext = hpke::single_shot_open::<ChaCha20Poly1305, KdfShake128, MlKem768>(
        &OpModeR::Base,
        &outgoing.private,
        &enc,
        OUTGOING_INFO,
        &encrypted.ciphertext,
        &aad,
    )?;
    if plaintext.len() != OUTGOING_NOTE_BYTES {
        return Err(NoteDecryptError::InvalidEncoding);
    }
    let note = decode_note(&plaintext[..NOTE_BYTES])?;
    let spend_key_commitment: [u8; 32] = plaintext[NOTE_BYTES..]
        .try_into()
        .map_err(|_| NoteDecryptError::InvalidEncoding)?;
    if note_commitment(profile_id, &spend_key_commitment, &note) != *commitment {
        return Err(NoteDecryptError::CommitmentMismatch);
    }
    Ok((note, spend_key_commitment))
}

pub fn encrypt_output(
    receiver_public: &[u8],
    outgoing_public: &[u8],
    profile_id: &[u8; 32],
    output_index: u32,
    spend_key_commitment: &[u8; 32],
    note: &NoteOpening,
) -> Result<EncryptedOutput, hpke::HpkeError> {
    let (commitment, recipient_ciphertext) = encrypt_note(
        receiver_public,
        profile_id,
        output_index,
        spend_key_commitment,
        note,
    )?;
    let outgoing_ciphertext = encrypt_outgoing_note(
        outgoing_public,
        profile_id,
        output_index,
        &commitment,
        spend_key_commitment,
        note,
    )?;
    Ok(EncryptedOutput {
        commitment,
        recipient_ciphertext,
        outgoing_ciphertext,
    })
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
    let aad = associated_data(profile_id, output_index, commitment);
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
    let aad = associated_data(profile_id, output_index, commitment);
    hpke::single_shot_open::<ChaCha20Poly1305, KdfShake128, MlKem768>(
        &OpModeR::Base,
        &receiver.private,
        &enc,
        INFO,
        &encrypted.ciphertext,
        &aad,
    )
}

fn associated_data(profile_id: &[u8; 32], output_index: u32, commitment: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(68);
    aad.extend_from_slice(profile_id);
    aad.extend_from_slice(&output_index.to_be_bytes());
    aad.extend_from_slice(commitment);
    aad
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_output_encoding_is_versioned_fixed_width_and_round_trips() {
        let receiver = ReceiverKey::generate().unwrap();
        let outgoing = OutgoingViewKey::generate();
        let profile = [0x29; 32];
        let note = NoteOpening {
            amount: 73,
            rho: [0x61; 32],
        };
        let spend_key_commitment = receiver.spend_key_commitment();
        let output = encrypt_output(
            &receiver.public_bytes(),
            &outgoing.public_bytes(),
            &profile,
            2,
            &spend_key_commitment,
            &note,
        )
        .unwrap();
        let encoded = output.encode();
        assert_eq!(encoded.len(), ENCRYPTED_OUTPUT_BYTES);
        assert_eq!(encoded[0], ENCRYPTED_OUTPUT_VERSION);

        let decoded = EncryptedOutput::decode(&encoded).unwrap();
        assert_eq!(decoded.encode(), encoded);
        assert_eq!(decoded.commitment, output.commitment);
        assert_eq!(
            decrypt_note(
                &receiver,
                &profile,
                2,
                &spend_key_commitment,
                &decoded.commitment,
                &decoded.recipient_ciphertext,
            )
            .unwrap(),
            note
        );
        assert_eq!(
            decrypt_outgoing_note(
                &outgoing,
                &profile,
                2,
                &decoded.commitment,
                &decoded.outgoing_ciphertext,
            )
            .unwrap(),
            (note, spend_key_commitment)
        );

        assert!(matches!(
            EncryptedOutput::decode(&encoded[..encoded.len() - 1]),
            Err(NoteDecryptError::InvalidEncoding)
        ));
        assert!(matches!(
            EncryptedOutput::decode(&[encoded.as_slice(), &[0]].concat()),
            Err(NoteDecryptError::InvalidEncoding)
        ));
        let mut unsupported_version = encoded;
        unsupported_version[0] ^= 1;
        assert!(matches!(
            EncryptedOutput::decode(&unsupported_version),
            Err(NoteDecryptError::InvalidEncoding)
        ));
    }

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

    #[test]
    fn outgoing_ciphertext_recovers_and_checks_the_committed_note() {
        let receiver = ReceiverKey::generate().unwrap();
        let outgoing = OutgoingViewKey::generate();
        let profile = [0x31; 32];
        let spend_key_commitment = receiver.spend_key_commitment();
        let note = NoteOpening {
            amount: 9001,
            rho: [0x67; 32],
        };
        let commitment = note_commitment(&profile, &spend_key_commitment, &note);
        let encrypted = encrypt_outgoing_note(
            &outgoing.public_bytes(),
            &profile,
            3,
            &commitment,
            &spend_key_commitment,
            &note,
        )
        .unwrap();
        assert_eq!(
            decrypt_outgoing_note(&outgoing, &profile, 3, &commitment, &encrypted).unwrap(),
            (note.clone(), spend_key_commitment)
        );
        assert!(decrypt_outgoing_note(&outgoing, &profile, 4, &commitment, &encrypted).is_err());

        let inconsistent_note = NoteOpening {
            amount: note.amount + 1,
            rho: note.rho,
        };
        let inconsistent = encrypt_outgoing_note(
            &outgoing.public_bytes(),
            &profile,
            3,
            &commitment,
            &spend_key_commitment,
            &inconsistent_note,
        )
        .unwrap();
        assert!(matches!(
            decrypt_outgoing_note(&outgoing, &profile, 3, &commitment, &inconsistent),
            Err(NoteDecryptError::CommitmentMismatch)
        ));
    }

    #[test]
    fn recipient_rejects_note_opening_that_does_not_match_commitment() {
        let receiver = ReceiverKey::generate().unwrap();
        let profile = [0x32; 32];
        let spend_key_commitment = receiver.spend_key_commitment();
        let committed_note = NoteOpening {
            amount: 700,
            rho: [0x54; 32],
        };
        let wrong_note = NoteOpening {
            amount: 701,
            rho: committed_note.rho,
        };
        let commitment = note_commitment(&profile, &spend_key_commitment, &committed_note);
        let wrong_ciphertext = encrypt(
            &receiver.public_bytes(),
            &profile,
            2,
            &commitment,
            &encode_note(&wrong_note),
        )
        .unwrap();
        assert!(matches!(
            decrypt_note(
                &receiver,
                &profile,
                2,
                &spend_key_commitment,
                &commitment,
                &wrong_ciphertext,
            ),
            Err(NoteDecryptError::CommitmentMismatch)
        ));
    }
}
