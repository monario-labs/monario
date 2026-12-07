#![forbid(unsafe_code)]

pub mod transport;

#[cfg(test)]
mod tests {
    use super::transport::{Identity, PeerPolicy, accept, client_config, connect, server_config};
    use ml_dsa::{
        ExpandedSigningKey, Generate, Keypair, MlDsa44, MlDsa65, MlDsa87, MlDsaParams,
        SignatureEncoding, Verifier, signature::RandomizedSigner,
    };
    use ml_kem::{
        MlKem768,
        kem::{Decapsulate, Encapsulate, Kem},
    };
    use rustls::{
        RootCertStore,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    };
    use std::{net::TcpListener, sync::Arc, thread};

    fn tls_pair() -> (rustls::ClientConfig, rustls::server::ServerConfig, String) {
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(["localhost".to_string()]).unwrap();
        let certificate = params.self_signed(&key_pair).unwrap();
        let der = CertificateDer::from(certificate.der().as_ref().to_vec());
        let private = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
        let mut roots = RootCertStore::empty();
        roots.add(der.clone()).unwrap();
        let client = client_config(roots).unwrap();
        let server = server_config(vec![der], private).unwrap();
        (client, server, "localhost".to_string())
    }

    fn exchange(
        client_profile: [u8; 32],
        server_profile: [u8; 32],
        wrong_pin: bool,
        send_hello: bool,
    ) -> bool {
        let (client_tls, server_tls, name) = tls_pair();
        let client_id = Identity::generate();
        let server_id = Identity::generate();
        let pin = if wrong_pin {
            Identity::generate().public_key()
        } else {
            server_id.public_key()
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server_key = server_id.public_key();
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let result = accept(
                socket,
                server_tls,
                &server_id,
                PeerPolicy::Any,
                server_profile,
                [9; 32],
            );
            if let Ok(mut connection) = result {
                if send_hello {
                    use std::io::Read;
                    let mut hello = [0; 5];
                    connection.read_exact(&mut hello).unwrap();
                    return hello == *b"HELLO";
                }
                return true;
            }
            false
        });
        let socket = std::net::TcpStream::connect(address).unwrap();
        let expected = if wrong_pin { pin } else { server_key };
        let result = connect(
            socket,
            client_tls,
            &name,
            &client_id,
            expected,
            client_profile,
            [9; 32],
        );
        let client_ok = result.is_ok();
        if let Ok(mut connection) = result {
            if send_hello {
                use std::io::Write;
                connection.write_all(b"HELLO").unwrap();
            }
        }
        let server_result = server.join().unwrap();
        client_ok && server_result
    }

    #[test]
    fn mlkem768_round_trip_and_implicit_rejection() {
        let (decapsulation_key, encapsulation_key) = MlKem768::generate_keypair();
        let (ciphertext, sender_key) = encapsulation_key.encapsulate();
        assert_eq!(sender_key, decapsulation_key.decapsulate(&ciphertext));
        let mut changed = ciphertext;
        changed[0] ^= 1;
        assert_ne!(sender_key, decapsulation_key.decapsulate(&changed));
    }

    #[test]
    fn mldsa65_round_trip_sizes_and_rejects_mutations() {
        let key = ml_dsa::SigningKey::<MlDsa65>::generate();
        let expanded = ExpandedSigningKey::<MlDsa65>::from_seed(key.as_seed());
        let message = b"Monario isolated PQ prototype";
        let mut rng = getrandom::SysRng;
        let signature = expanded.try_sign_with_rng(&mut rng, message).unwrap();
        assert_eq!(expanded.verifying_key().encode().len(), 1_952);
        assert_eq!(signature.to_bytes().len(), 3_309);
        expanded
            .verifying_key()
            .verify(message, &signature)
            .unwrap();
        let mut changed = signature.to_bytes().as_slice().to_vec();
        changed[0] ^= 1;
        let encoded = ml_dsa::EncodedSignature::<MlDsa65>::try_from(changed.as_slice()).unwrap();
        let decoded = ml_dsa::Signature::<MlDsa65>::decode(&encoded).unwrap();
        assert!(expanded.verifying_key().verify(message, &decoded).is_err());
    }

    fn parameter_set<P: MlDsaParams>(public_len: usize, signature_len: usize) {
        let key = ml_dsa::SigningKey::<P>::generate();
        let expanded = ExpandedSigningKey::<P>::from_seed(key.as_seed());
        let message = b"FIPS 204 parameter-set smoke test";
        let mut rng = getrandom::SysRng;
        let signature = expanded.try_sign_with_rng(&mut rng, message).unwrap();
        assert_eq!(expanded.verifying_key().encode().len(), public_len);
        assert_eq!(signature.to_bytes().len(), signature_len);
        expanded
            .verifying_key()
            .verify(message, &signature)
            .unwrap();
    }

    #[test]
    fn all_fips204_parameter_sets_round_trip_with_expected_sizes() {
        parameter_set::<MlDsa44>(1_312, 2_420);
        parameter_set::<MlDsa65>(1_952, 3_309);
        parameter_set::<MlDsa87>(2_592, 4_627);
    }

    #[test]
    fn aws_lc_rcgen_mldsa_pkcs8_decodes_to_the_same_rustcrypto_identity() {
        use ml_dsa::pkcs8::PrivateKeyInfoRef;

        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
        let private = pair.serialize_der();
        let info = PrivateKeyInfoRef::try_from(private.as_slice()).unwrap();
        let signing = ml_dsa::SigningKey::<MlDsa65>::try_from(info).unwrap();
        assert_eq!(
            pair.public_key_raw(),
            signing.verifying_key().encode().as_slice()
        );
    }

    #[test]
    fn rustls_accepts_mldsa_tls_certificate_from_the_persisted_seed() {
        use ml_dsa::pkcs8::{EncodePrivateKey, PrivateKeyInfoRef};

        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
        let private = pair.serialize_der();
        let info = PrivateKeyInfoRef::try_from(private.as_slice()).unwrap();
        let signing = ml_dsa::SigningKey::<MlDsa65>::try_from(info).unwrap();
        let pkcs8 = signing.to_pkcs8_der().unwrap();
        let certificate = rcgen::CertificateParams::new(["localhost".to_string()])
            .unwrap()
            .self_signed(&pair)
            .unwrap();
        let der = CertificateDer::from(certificate.der().as_ref().to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_bytes().to_vec()));
        let _ = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key)
        .unwrap();
    }

    #[test]
    fn tls13_hybrid_handshake_authenticates_pinned_pq_identities_without_fallback() {
        assert!(exchange([2; 32], [2; 32], false, false));
    }

    #[test]
    fn implemented_transport_rejects_wrong_pins_and_profiles_before_hello() {
        assert!(!exchange([2; 32], [2; 32], true, false));
        assert!(!exchange([2; 32], [3; 32], false, false));
    }

    #[test]
    fn tls_hybrid_authenticates_over_local_tcp_and_gates_application_hello() {
        assert!(exchange([2; 32], [2; 32], false, true));
    }
}
