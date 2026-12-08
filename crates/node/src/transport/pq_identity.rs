//! Separately provisioned post-quantum peer identity for the opt-in testnet.
//! It is independent of the legacy X25519 node identity and wallet keys.

#[cfg(feature = "pq-testnet")]
use ml_dsa::{
    EncodedSignature, Keypair, MlDsa65, Signature, SignatureEncoding, Verifier,
    signature::RandomizedSigner,
};
#[cfg(feature = "pq-testnet")]
use sha2::{Digest, Sha256};
#[cfg(feature = "pq-testnet")]
use zeroize::{Zeroize, Zeroizing};

/// ML-DSA-65 transport identity. Available only in `pq-testnet` builds.
#[cfg(feature = "pq-testnet")]
pub struct PqIdentity {
    seed: Zeroizing<[u8; 32]>,
    signing_key: ml_dsa::SigningKey<ml_dsa::MlDsa65>,
    certificate: Vec<u8>,
}

#[cfg(feature = "pq-testnet")]
impl Clone for PqIdentity {
    fn clone(&self) -> Self {
        let mut identity = Self::from_seed(Zeroizing::new(*self.seed));
        identity.certificate.clone_from(&self.certificate);
        identity
    }
}

/// Placeholder type in ordinary builds so the persistent store can represent
/// an old identity file without making PQ support part of the default binary.
#[cfg(not(feature = "pq-testnet"))]
pub struct PqIdentity;

#[cfg(feature = "pq-testnet")]
impl PqIdentity {
    const AUTH_DOMAIN: &'static [u8] = b"Monario/PQ-peer-auth/test-v2\0";
    const MAX_TRANSCRIPT: usize = 4_096;

    /// Generate an independent ML-DSA identity and matching TLS certificate.
    /// Never derive it from a wallet key or the legacy X25519 node identity.
    pub(crate) fn generate() -> Result<Self, crate::Error> {
        use ml_dsa::pkcs8::PrivateKeyInfoRef;

        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)
            .map_err(|_| crate::Error::Entropy)?;
        let private_der = Zeroizing::new(key_pair.serialize_der());
        let private_info = PrivateKeyInfoRef::try_from(private_der.as_slice())
            .map_err(|_| crate::Error::Configuration)?;
        let signing_key = ml_dsa::SigningKey::<MlDsa65>::try_from(private_info)
            .map_err(|_| crate::Error::Configuration)?;
        let seed_bytes: [u8; 32] = signing_key
            .as_seed()
            .as_slice()
            .try_into()
            .map_err(|_| crate::Error::Configuration)?;
        let seed = Zeroizing::new(seed_bytes);
        let peer_id = peer_id_for(&signing_key);
        let params = rcgen::CertificateParams::new([peer_server_name(&peer_id)])
            .map_err(|_| crate::Error::Configuration)?;
        let certificate = params
            .self_signed(&key_pair)
            .map_err(|_| crate::Error::Configuration)?
            .der()
            .as_ref()
            .to_vec();
        Ok(Self {
            seed,
            signing_key,
            certificate,
        })
    }

    pub(crate) fn from_seed(seed: Zeroizing<[u8; 32]>) -> Self {
        let mut key_seed = ml_dsa::Seed::from(*seed);
        let signing_key = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&key_seed);
        key_seed.zeroize();
        Self {
            seed,
            signing_key,
            certificate: Vec::new(),
        }
    }

    pub(crate) fn from_seed_and_certificate(
        seed: Zeroizing<[u8; 32]>,
        certificate: Vec<u8>,
    ) -> Result<Self, crate::Error> {
        if certificate.is_empty() || certificate.len() > 8_192 {
            return Err(crate::Error::Configuration);
        }
        let mut identity = Self::from_seed(seed);
        identity.certificate = certificate;
        Ok(identity)
    }

    pub fn certificate(&self) -> Option<&[u8]> {
        (!self.certificate.is_empty()).then_some(&self.certificate)
    }

    pub(crate) fn private_key_der(&self) -> Result<Zeroizing<Vec<u8>>, crate::Error> {
        use ml_dsa::pkcs8::EncodePrivateKey;

        let private_der = self
            .signing_key
            .to_pkcs8_der()
            .map_err(|_| crate::Error::Configuration)?;
        Ok(Zeroizing::new(private_der.as_bytes().to_vec()))
    }

    pub(crate) fn storage_payload(&self) -> Option<Zeroizing<Vec<u8>>> {
        let mut payload = Zeroizing::new(Vec::new());
        if let Some(certificate) = self.certificate() {
            let certificate_len = u16::try_from(certificate.len()).ok()?;
            payload.push(2);
            payload.extend_from_slice(self.seed.as_ref());
            payload.extend_from_slice(&certificate_len.to_le_bytes());
            payload.extend_from_slice(certificate);
            return Some(payload);
        }
        payload.push(1);
        payload.extend_from_slice(self.seed.as_ref());
        Some(payload)
    }

    pub fn public_key(&self) -> ml_dsa::EncodedVerifyingKey<ml_dsa::MlDsa65> {
        self.signing_key.verifying_key().encode()
    }

    pub fn peer_id(&self) -> [u8; 32] {
        peer_id_for(&self.signing_key)
    }

    /// Sign a bounded, domain-separated, channel-bound peer-authentication transcript.
    pub fn sign_transcript(&self, transcript: &[u8]) -> Result<Vec<u8>, crate::Error> {
        if transcript.len() > Self::MAX_TRANSCRIPT || !transcript.starts_with(Self::AUTH_DOMAIN) {
            return Err(crate::Error::Protocol);
        }
        let mut rng = getrandom::SysRng;
        self.signing_key
            .expanded_key()
            .try_sign_with_rng(&mut rng, transcript)
            .map(|signature| signature.to_bytes().as_slice().to_vec())
            .map_err(|_| crate::Error::Entropy)
    }

    pub fn verify_transcript(
        public_key: &ml_dsa::EncodedVerifyingKey<MlDsa65>,
        transcript: &[u8],
        signature: &[u8],
    ) -> bool {
        if transcript.len() > Self::MAX_TRANSCRIPT || !transcript.starts_with(Self::AUTH_DOMAIN) {
            return false;
        }
        let Ok(encoded) = EncodedSignature::<MlDsa65>::try_from(signature) else {
            return false;
        };
        let Some(signature) = Signature::<MlDsa65>::decode(&encoded) else {
            return false;
        };
        ml_dsa::VerifyingKey::<MlDsa65>::decode(public_key)
            .verify(transcript, &signature)
            .is_ok()
    }
}

#[cfg(feature = "pq-testnet")]
fn peer_id_for(signing_key: &ml_dsa::SigningKey<MlDsa65>) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"Monario/p2p-peer-id/v2\0");
    digest.update(signing_key.verifying_key().encode().as_slice());
    digest.finalize().into()
}

#[cfg(feature = "pq-testnet")]
fn peer_server_name(peer_id: &[u8; 32]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let hex: String = peer_id
        .iter()
        .flat_map(|byte| {
            [
                char::from(DIGITS[(byte >> 4) as usize]),
                char::from(DIGITS[(byte & 15) as usize]),
            ]
        })
        .collect();
    format!("{}.{}.monario", &hex[..32], &hex[32..])
}

#[cfg(all(test, feature = "pq-testnet"))]
mod tests {
    use super::*;

    #[test]
    fn transcript_signatures_bind_the_exact_transcript_and_key() {
        let first = PqIdentity::generate().unwrap();
        let second = PqIdentity::generate().unwrap();
        let transcript = b"Monario/PQ-peer-auth/test-v2\0transcript";
        let signature = first.sign_transcript(transcript).unwrap();
        assert!(PqIdentity::verify_transcript(
            &first.public_key(),
            transcript,
            &signature
        ));
        assert!(!PqIdentity::verify_transcript(
            &second.public_key(),
            transcript,
            &signature
        ));
        assert!(!PqIdentity::verify_transcript(
            &first.public_key(),
            b"changed transcript",
            &signature
        ));
        assert!(!PqIdentity::verify_transcript(
            &first.public_key(),
            transcript,
            &signature[..signature.len() - 1]
        ));
        assert!(first.sign_transcript(b"unscoped message").is_err());
        assert!(!PqIdentity::verify_transcript(
            &first.public_key(),
            &vec![b'x'; PqIdentity::MAX_TRANSCRIPT + 1],
            &signature
        ));
    }
}

#[cfg(not(feature = "pq-testnet"))]
impl PqIdentity {
    pub(crate) fn storage_payload(&self) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        None
    }
}
