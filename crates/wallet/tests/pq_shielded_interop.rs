//! Check encrypted note compatibility without linking the prover into the wallet.
#![cfg(feature = "pq-shielded-testnet")]

use monario_wallet::{
    Network, Scope, Seed,
    pq_shielded::{PqShieldedEncryptedOutput, PqShieldedRecipient},
};
use sha2::{Digest, Sha256};

#[path = "../../../tools/pq-shielded-prototype/src/note_encryption.rs"]
mod prototype;

#[test]
fn pq_shielded_interop_both_directions() {
    let profile = [0x54; 32];
    let seed = Seed::from_bytes(&[0x42; 32]).unwrap();
    let recipient = seed
        .pq_shielded_testnet_key(Network::Test, profile, 0, Scope::External, 0)
        .unwrap();
    let sender = seed
        .pq_shielded_testnet_outgoing_key(Network::Test, profile, 1)
        .unwrap();
    let opening = prototype::NoteOpening {
        amount: 123456789,
        rho: [17; 32],
    };
    let output = prototype::encrypt_output(
        &recipient.public_key_bytes(),
        &sender.public_key_bytes(),
        &profile,
        1,
        &recipient.spend_key_commitment(),
        &opening,
    )
    .unwrap();
    let decoded = PqShieldedEncryptedOutput::decode(&output.encode()).unwrap();
    let (key, ct) = decoded.recipient_ciphertext();
    let received = recipient
        .open_note(1, &decoded.commitment(), key, ct)
        .unwrap();
    assert_eq!(received.amount(), opening.amount);
    assert_eq!(received.rho(), &opening.rho);
    let (key, ct) = decoded.outgoing_ciphertext();
    let sent = sender
        .open_outgoing_note(1, &decoded.commitment(), key, ct)
        .unwrap();
    assert_eq!(sent.commitment(), received.commitment());

    let other = prototype::ReceiverKey::generate().unwrap();
    let key_commitment = Sha256::new()
        .chain_update(b"MNK1")
        .chain_update(other.spend_secret_for_prototype_witness())
        .finalize();
    assert_eq!(key_commitment.as_slice(), other.spend_key_commitment());
    let address = PqShieldedRecipient::from_parts(
        Network::Test,
        profile,
        &other.public_bytes(),
        other.spend_key_commitment(),
    )
    .unwrap();
    let payment = sender.encrypt_output(0, &address, 987654321).unwrap();
    let record = prototype::EncryptedOutput::decode(&payment.encode()).unwrap();
    let note = prototype::decrypt_note(
        &other,
        &profile,
        0,
        &other.spend_key_commitment(),
        &record.commitment,
        &record.recipient_ciphertext,
    )
    .unwrap();
    assert_eq!(note.amount, 987654321);
    assert_eq!(record.commitment, payment.commitment());
}
