use std::{
    error::Error,
    time::{Duration, Instant},
};

use binius_core::word::Word;
use binius_frontend::{Circuit, CircuitBuilder, CircuitStat, Wire, WitnessFiller};
use binius_hash::sha256::Sha256HashSuite;
use binius_prover::{OptimalPackedB128, zk_config::ZKProver};
use binius_transcript::ProverTranscript;
use binius_verifier::{
    config::StdChallenger, transcript::VerifierTranscript, zk_config::ZKVerifier,
};
use monario_pq_shielded_prototype::{
    chacha20::{chacha20_block, chacha20_xor_40},
    mlkem::cbd_eta2,
    shake::{sha3_512_fixed, shake256_fixed},
};
use sha3::{Digest, Sha3_512};
use shake::{ExtendableOutput, Shake256, Update, XofReader};

fn report_sha3_g_cost() -> Result<(), Box<dyn Error>> {
    const INPUT_BYTES: usize = 64;

    let input_bytes = [0x39; INPUT_BYTES];
    let digest = Sha3_512::digest(input_bytes);
    let builder = CircuitBuilder::new();
    let input_wires = (0..INPUT_BYTES.div_ceil(8))
        .map(|_| builder.add_witness())
        .collect::<Vec<_>>();
    let computed = sha3_512_fixed(&builder, &input_wires, INPUT_BYTES);
    let output_wires = computed
        .into_iter()
        .enumerate()
        .map(|(index, computed)| {
            let public = builder.add_inout();
            builder.assert_eq(format!("g_output_{index}"), computed, public);
            public
        })
        .collect::<Vec<_>>();

    let circuit = builder.build();
    let label = "ML-KEM G = SHA3-512(m || H(ek)), 64-byte input";
    let mut witness = circuit.new_witness_filler();
    fill_bytes(&mut witness, &input_wires, &input_bytes);
    fill_bytes(&mut witness, &output_wires, &digest);
    prove_and_verify(&circuit, witness, &output_wires, label)?;
    Ok(())
}

fn report_prf_cost() -> Result<(), Box<dyn Error>> {
    const INPUT_BYTES: usize = 33;
    const OUTPUT_BYTES: usize = 128;

    let input_bytes = [0x6d; INPUT_BYTES];
    let mut expected = [0; OUTPUT_BYTES];
    let mut hasher = Shake256::default();
    hasher.update(&input_bytes);
    hasher.finalize_xof().read(&mut expected);
    let builder = CircuitBuilder::new();
    let input_wires = (0..INPUT_BYTES.div_ceil(8))
        .map(|_| builder.add_witness())
        .collect::<Vec<_>>();
    let output = shake256_fixed(&builder, &input_wires, INPUT_BYTES, OUTPUT_BYTES);
    let output_wires = output
        .into_iter()
        .enumerate()
        .map(|(index, computed)| {
            let public = builder.add_inout();
            builder.assert_eq(format!("prf_output_{index}"), computed, public);
            public
        })
        .collect::<Vec<_>>();

    let circuit = builder.build();
    let label = "ML-KEM PRF₂ = SHAKE256(seed || nonce), 128-byte output";
    let mut witness = circuit.new_witness_filler();
    fill_bytes(&mut witness, &input_wires, &input_bytes);
    fill_bytes(&mut witness, &output_wires, &expected);
    prove_and_verify(&circuit, witness, &output_wires, label)?;
    Ok(())
}

fn report_prf_cbd_cost() -> Result<(), Box<dyn Error>> {
    const INPUT_BYTES: usize = 33;
    const OUTPUT_BYTES: usize = 128;

    let input_bytes = [0x6d; INPUT_BYTES];
    let mut prf_bytes = [0; OUTPUT_BYTES];
    let mut hasher = Shake256::default();
    hasher.update(&input_bytes);
    hasher.finalize_xof().read(&mut prf_bytes);
    let expected = cbd_eta2_reference(&prf_bytes);
    let builder = CircuitBuilder::new();
    let input_wires = (0..INPUT_BYTES.div_ceil(8))
        .map(|_| builder.add_witness())
        .collect::<Vec<_>>();
    let prf_wires = shake256_fixed(&builder, &input_wires, INPUT_BYTES, OUTPUT_BYTES);
    let coefficients = cbd_eta2(&builder, &prf_wires);
    let output_wires = coefficients
        .into_iter()
        .enumerate()
        .map(|(index, computed)| {
            let public = builder.add_inout();
            builder.assert_eq(format!("cbd_eta2_coefficient_{index}"), computed, public);
            public
        })
        .collect::<Vec<_>>();

    let circuit = builder.build();
    let label = "ML-KEM PRF₂ + SamplePolyCBD₂, 33-byte input, 256 coefficients";
    let mut witness = circuit.new_witness_filler();
    fill_bytes(&mut witness, &input_wires, &input_bytes);
    for (wire, coefficient) in output_wires.iter().zip(expected) {
        witness[*wire] = Word(u64::from(coefficient));
    }
    prove_and_verify(&circuit, witness, &output_wires, label)?;
    Ok(())
}

fn report_chacha20_note_encryption_cost() -> Result<(), Box<dyn Error>> {
    let key_bytes: [u8; 32] = std::array::from_fn(|index| index as u8);
    let nonce_bytes = [
        0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
    ];
    let expected_bytes = [
        0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20, 0x71,
        0xc4, 0xc7, 0xd1, 0xf4, 0xc7, 0x33, 0xc0, 0x68, 0x03, 0x04, 0x22, 0xaa, 0x9a, 0xc3, 0xd4,
        0x6c, 0x4e, 0xd2, 0x82, 0x64, 0x46, 0x07, 0x9f, 0xaa, 0x09, 0x14, 0xc2, 0xd7, 0x05, 0xd9,
        0x8b, 0x02, 0xa2, 0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9, 0xcb, 0xd0, 0x83, 0xe8,
        0xa2, 0x50, 0x3c, 0x4e,
    ];
    let expected = expected_bytes
        .chunks_exact(4)
        .map(|chunk| u32::from_le_bytes(chunk.try_into().expect("four-byte block word")))
        .collect::<Vec<_>>();
    let plaintext_bytes = [0x5a; 40];
    let ciphertext_bytes: [u8; 40] =
        std::array::from_fn(|index| plaintext_bytes[index] ^ expected_bytes[index]);
    let builder = CircuitBuilder::new();
    let key = std::array::from_fn(|_| builder.add_witness());
    let counter = builder.add_witness();
    let nonce = std::array::from_fn(|_| builder.add_witness());
    let computed = chacha20_block(&builder, &key, counter, &nonce);
    let plaintext = std::array::from_fn(|_| builder.add_witness());
    let ciphertext = chacha20_xor_40(&builder, &computed, &plaintext);
    let mut output = computed
        .into_iter()
        .enumerate()
        .map(|(index, computed)| {
            let public = builder.add_inout();
            builder.assert_eq(format!("chacha20_block_{index}"), computed, public);
            public
        })
        .collect::<Vec<_>>();
    output.extend(ciphertext.into_iter().enumerate().map(|(index, computed)| {
        let public = builder.add_inout();
        builder.assert_eq(format!("chacha20_ciphertext_{index}"), computed, public);
        public
    }));
    let circuit = builder.build();
    let mut witness = circuit.new_witness_filler();
    for (wire, chunk) in key.iter().zip(key_bytes.chunks_exact(4)) {
        witness[*wire] = Word(u64::from(u32::from_le_bytes(
            chunk.try_into().expect("four-byte key word"),
        )));
    }
    witness[counter] = Word(1);
    for (wire, chunk) in nonce.iter().zip(nonce_bytes.chunks_exact(4)) {
        witness[*wire] = Word(u64::from(u32::from_le_bytes(
            chunk.try_into().expect("four-byte nonce word"),
        )));
    }
    fill_bytes(&mut witness, &plaintext, &plaintext_bytes);
    for (wire, value) in output.iter().zip(expected) {
        witness[*wire] = Word(u64::from(value));
    }
    for (wire, chunk) in output[16..].iter().zip(ciphertext_bytes.chunks_exact(8)) {
        witness[*wire] = Word(u64::from_le_bytes(
            chunk.try_into().expect("eight-byte ciphertext word"),
        ));
    }
    prove_and_verify(
        &circuit,
        witness,
        &output,
        "ChaCha20 RFC 8439 block plus 40-byte note encryption",
    )?;
    Ok(())
}

fn cbd_eta2_reference(input: &[u8; 128]) -> [u16; 256] {
    std::array::from_fn(|index| {
        let byte = input[index / 2];
        let nibble = (byte >> ((index % 2) * 4)) & 0x0f;
        let x = (nibble & 1).count_ones() + ((nibble >> 1) & 1).count_ones();
        let y = ((nibble >> 2) & 1).count_ones() + ((nibble >> 3) & 1).count_ones();
        (x as i32 - y as i32).rem_euclid(3329) as u16
    })
}

fn fill_bytes(witness: &mut WitnessFiller<'_>, wires: &[Wire], bytes: &[u8]) {
    for (wire, chunk) in wires.iter().zip(bytes.chunks(8)) {
        let mut word = [0; 8];
        word[..chunk.len()].copy_from_slice(chunk);
        witness[*wire] = Word(u64::from_le_bytes(word));
    }
}

fn prove_and_verify(
    circuit: &Circuit,
    mut witness: WitnessFiller<'_>,
    public_wires: &[Wire],
    label: &str,
) -> Result<(), Box<dyn Error>> {
    circuit.populate_wire_witness(&mut witness)?;
    let public = public_wires
        .iter()
        .map(|wire| witness[*wire])
        .collect::<Vec<_>>();
    let witness = witness.into_value_vec();
    circuit.constraint_system().verify(&witness)?;
    let verifier = ZKVerifier::<Sha256HashSuite>::setup(circuit.constraint_system().clone(), 1)?;
    let prover = ZKProver::<OptimalPackedB128, Sha256HashSuite>::setup(&verifier)?;
    let mut prove_times = Vec::with_capacity(3);
    let mut verify_times = Vec::with_capacity(3);
    let mut proof_bytes = 0;
    for _ in 0..3 {
        let prove_started = Instant::now();
        let mut transcript = ProverTranscript::new(StdChallenger::default());
        prover.prove(&witness, rand::rng(), &mut transcript)?;
        let proof = transcript.finalize();
        prove_times.push(prove_started.elapsed());
        proof_bytes = proof.len();

        let verify_started = Instant::now();
        let mut verifier_transcript = VerifierTranscript::new(StdChallenger::default(), proof);
        verifier.verify(&public, &mut verifier_transcript)?;
        verifier_transcript.finalize()?;
        verify_times.push(verify_started.elapsed());
    }

    println!("{label}");
    println!("{}", CircuitStat::collect(circuit));
    println!("Proof bytes: {proof_bytes}");
    println!("Median prove time (3 runs): {:?}", median(prove_times));
    println!("Median verify time (3 runs): {:?}", median(verify_times));
    Ok(())
}

fn median(mut times: Vec<Duration>) -> Duration {
    times.sort_unstable();
    times[times.len() / 2]
}

fn main() -> Result<(), Box<dyn Error>> {
    report_sha3_g_cost()?;
    report_prf_cost()?;
    report_prf_cbd_cost()?;
    report_chacha20_note_encryption_cost()?;
    Ok(())
}
