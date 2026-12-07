use fips205::{
    slh_dsa_shake_128s,
    traits::{SerDes, Signer, Verifier as SlhVerifier},
};
use ml_dsa::signature::RandomizedSigner;
use ml_dsa::{
    ExpandedSigningKey, Generate, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, SignatureEncoding,
    Verifier,
};
use ml_kem::{
    MlKem768,
    kem::{Decapsulate, Encapsulate, Kem, KeyExport},
};
use std::time::{Duration, Instant};

fn median(mut samples: Vec<Duration>) -> Duration {
    samples.sort_unstable();
    samples[samples.len() / 2]
}

fn benchmark_mldsa<P: MlDsaParams>(name: &str) {
    const ITERATIONS: usize = 101;
    let message = b"Monario PQ output authorization prototype v1";

    let start = Instant::now();
    let signing_key = ml_dsa::SigningKey::<P>::generate();
    let keygen = start.elapsed();
    let expanded = ExpandedSigningKey::<P>::from_seed(signing_key.as_seed());
    let verifying_key = expanded.verifying_key();
    let mut rng = getrandom::SysRng;
    let mut signing = Vec::with_capacity(ITERATIONS);
    let mut verifying = Vec::with_capacity(ITERATIONS);
    let mut signature_bytes = 0;

    for _ in 0..ITERATIONS {
        let start = Instant::now();
        let signature = expanded
            .try_sign_with_rng(&mut rng, message)
            .expect("system randomness must be available");
        signing.push(start.elapsed());
        signature_bytes = signature.to_bytes().len();

        let start = Instant::now();
        verifying_key
            .verify(message, &signature)
            .expect("fresh signature must verify");
        verifying.push(start.elapsed());
    }

    println!("{name}; NOT consensus-ready");
    println!("public key bytes: {}", verifying_key.encode().len());
    println!("signature bytes: {signature_bytes}");
    println!("key generation: {} us", keygen.as_micros());
    println!(
        "hedged sign median (101): {} us",
        median(signing).as_micros()
    );
    println!("verify median (101): {} us", median(verifying).as_micros());
}

fn benchmark_transaction_authorization() {
    use monario_pq_signature_prototype::transaction_auth::{
        Authorization, Output, TransactionEffects,
    };

    const ITERATIONS: usize = 101;
    let profile = [0x42; 32];
    let start = Instant::now();
    let signing_key = ml_dsa::SigningKey::<MlDsa65>::generate();
    let keygen = start.elapsed();
    let expanded = ExpandedSigningKey::<MlDsa65>::from_seed(signing_key.as_seed());
    let key_commitment =
        Authorization::key_commitment(expanded.verifying_key().encode().as_slice())
            .expect("generated public key must encode");
    let effects = TransactionEffects::new(
        vec![Output {
            key_commitment: [0x61; 32],
            value_atoms: 123_456_789,
        }],
        1_000,
        2_000,
    )
    .expect("benchmark effects must be valid");
    let mut signing = Vec::with_capacity(ITERATIONS);
    let mut verifying = Vec::with_capacity(ITERATIONS);
    let mut encoded_bytes = 0;

    for input_index in 0..ITERATIONS {
        let start = Instant::now();
        let authorization =
            Authorization::sign(&expanded, profile, [0x51; 32], input_index as u32, &effects)
                .expect("system randomness must be available");
        signing.push(start.elapsed());
        let encoded = authorization.encode().expect("canonical authorization");
        encoded_bytes = encoded.len();

        let start = Instant::now();
        Authorization::decode(&encoded)
            .expect("canonical authorization")
            .verify(
                profile,
                key_commitment,
                [0x51; 32],
                input_index as u32,
                &effects,
            )
            .expect("fresh spend authorization must verify");
        verifying.push(start.elapsed());
    }

    println!("\nML-DSA-65 transparent spend authorization prototype; NOT consensus-ready");
    println!("canonical authorization bytes: {encoded_bytes}");
    println!("key generation: {} us", keygen.as_micros());
    println!("sign median (101): {} us", median(signing).as_micros());
    println!(
        "decode + verify median (101): {} us",
        median(verifying).as_micros()
    );
}

fn benchmark_slh_dsa_shake_128s() {
    const ITERATIONS: usize = 11;
    let message = b"Monario isolated FIPS 205 transaction-signature comparison";
    let context = b"Monario/PQ-spend-test/v1";

    let start = Instant::now();
    let (public_key, private_key) =
        slh_dsa_shake_128s::try_keygen().expect("system randomness must be available");
    let keygen = start.elapsed();
    let public_bytes = public_key.into_bytes();
    let public_key = slh_dsa_shake_128s::PublicKey::try_from_bytes(public_bytes)
        .expect("fresh SLH-DSA public key must decode");
    let mut signing = Vec::with_capacity(ITERATIONS);
    let mut verifying = Vec::with_capacity(ITERATIONS);

    for _ in 0..ITERATIONS {
        let start = Instant::now();
        let signature = private_key
            .try_sign(message, context, true)
            .expect("system randomness must be available");
        signing.push(start.elapsed());
        assert_eq!(signature.len(), 7_856);

        let start = Instant::now();
        assert!(public_key.verify(message, &signature, context));
        verifying.push(start.elapsed());
    }

    println!("\nSLH-DSA-SHAKE-128s FIPS 205 isolated comparison; NOT consensus-ready");
    println!("public key bytes: {}", public_bytes.len());
    println!("signature bytes: 7856");
    println!("key generation: {} us", keygen.as_micros());
    println!(
        "hedged sign median (11): {} us",
        median(signing).as_micros()
    );
    println!("verify median (11): {} us", median(verifying).as_micros());
}

fn benchmark_mlkem768() {
    const ITERATIONS: usize = 101;
    let start = Instant::now();
    let (decapsulation_key, encapsulation_key) = MlKem768::generate_keypair();
    let keygen = start.elapsed();
    let mut encapsulating = Vec::with_capacity(ITERATIONS);
    let mut decapsulating = Vec::with_capacity(ITERATIONS);
    let mut ciphertext_bytes = 0;

    for _ in 0..ITERATIONS {
        let start = Instant::now();
        let (ciphertext, sender_key) = encapsulation_key.encapsulate();
        encapsulating.push(start.elapsed());
        ciphertext_bytes = ciphertext.len();

        let start = Instant::now();
        let receiver_key = decapsulation_key.decapsulate(&ciphertext);
        decapsulating.push(start.elapsed());
        assert_eq!(sender_key, receiver_key);
    }

    println!("ML-KEM-768 isolated prototype; NOT network-ready");
    println!(
        "encapsulation public key bytes: {}",
        encapsulation_key.to_bytes().len()
    );
    println!("ciphertext bytes: {ciphertext_bytes}");
    println!("key generation: {} us", keygen.as_micros());
    println!(
        "encapsulation median (101): {} us",
        median(encapsulating).as_micros()
    );
    println!(
        "decapsulation median (101): {} us",
        median(decapsulating).as_micros()
    );
}

fn main() {
    benchmark_slh_dsa_shake_128s();
    benchmark_mlkem768();
    benchmark_mldsa::<MlDsa44>("ML-DSA-44 isolated prototype");
    benchmark_mldsa::<MlDsa65>("\nML-DSA-65 isolated prototype");
    benchmark_mldsa::<MlDsa87>("\nML-DSA-87 isolated prototype");
    benchmark_transaction_authorization();

    const ITERATIONS: usize = 101;

    let secret = secp256k1::SecretKey::from_secret_bytes([7; 32]).expect("fixed benchmark key");
    let public = secp256k1::PublicKey::from_secret_key(&secret);
    let digest = secp256k1::Message::from_digest([9; 32]);
    let mut ecdsa_signing = Vec::with_capacity(ITERATIONS);
    let mut ecdsa_verifying = Vec::with_capacity(ITERATIONS);
    let mut ecdsa_signature_bytes = 0;

    for _ in 0..ITERATIONS {
        let start = Instant::now();
        let signature = secp256k1::ecdsa::sign(digest, &secret);
        ecdsa_signing.push(start.elapsed());
        ecdsa_signature_bytes = signature.serialize_der().len();

        let start = Instant::now();
        secp256k1::ecdsa::verify(&signature, digest, &public).expect("fresh signature must verify");
        ecdsa_verifying.push(start.elapsed());
    }

    println!("\nsecp256k1 ECDSA local baseline; same host/compiler");
    println!("compressed public key bytes: {}", public.serialize().len());
    println!("DER signature bytes: {ecdsa_signature_bytes}");
    println!(
        "sign median (101): {} us",
        median(ecdsa_signing).as_micros()
    );
    println!(
        "verify median (101): {} us",
        median(ecdsa_verifying).as_micros()
    );
}
