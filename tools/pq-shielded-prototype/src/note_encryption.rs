//! Isolated HPKE note-encryption experiment; not a wallet or consensus format.

use hpke::{
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305,
    kdf::KdfShake128, kem::MlKem768,
};

const INFO: &[u8] = b"Monario/testnet/pq-note-encryption/v1";

pub struct ReceiverKey {
    private: <MlKem768 as KemTrait>::PrivateKey,
    public: <MlKem768 as KemTrait>::PublicKey,
}

impl ReceiverKey {
    pub fn generate() -> Self {
        let (private, public) = MlKem768::gen_keypair();
        Self { private, public }
    }

    pub fn public_bytes(&self) -> Vec<u8> {
        self.public.to_bytes().to_vec()
    }
}

pub struct EncryptedNote {
    pub encapsulated_key: Vec<u8>,
    pub ciphertext: Vec<u8>,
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
        let receiver = ReceiverKey::generate();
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

        let other_receiver = ReceiverKey::generate();
        assert!(decrypt(&other_receiver, &profile, 7, &commitment, &encrypted).is_err());

        let mut tampered = EncryptedNote {
            encapsulated_key: encrypted.encapsulated_key.clone(),
            ciphertext: encrypted.ciphertext.clone(),
        };
        tampered.ciphertext[0] ^= 1;
        assert!(decrypt(&receiver, &profile, 7, &commitment, &tampered).is_err());
    }
}
