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
    Ok(())
}
