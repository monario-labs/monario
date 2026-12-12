use sha2::{Digest, Sha256};

pub(super) const DOMAIN: [u8; 4] = *b"MNF2";

pub(super) fn derive(
    profile: &[u8; 32],
    secret: &[u8; 32],
    commitment: &[u8; 32],
    position: u32,
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(DOMAIN);
    digest.update(profile);
    digest.update(secret);
    digest.update(commitment);
    digest.update(position.to_be_bytes());
    digest.finalize().into()
}

#[test]
fn canonical_position_and_field_order() {
    assert_eq!(
        derive(&[1; 32], &[2; 32], &[3; 32], 0x80000001),
        [
            9, 205, 175, 86, 224, 91, 176, 128, 164, 48, 123, 82, 156, 230, 132, 21, 139, 233, 109,
            117, 65, 6, 90, 123, 182, 97, 44, 22, 52, 112, 196, 66
        ]
    );
}
