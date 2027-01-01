use std::{error::Error, time::Instant};

use binius_circuits::sha256::sha256_fixed;
use binius_core::word::Word;
use binius_frontend::{CircuitBuilder, Wire};
use binius_hash::sha256::Sha256HashSuite;
use binius_prover::{OptimalPackedB128, zk_config::ZKProver};
use binius_transcript::ProverTranscript;
use binius_verifier::{
    config::StdChallenger, transcript::VerifierTranscript, zk_config::ZKVerifier,
};
use sha2::{Digest, Sha256};

#[cfg(test)]
mod shake;

const NOTE_DOMAIN: [u8; 4] = *b"MNR1";
const FEE: u64 = 1;

fn assert_no_u64_overflow(builder: &CircuitBuilder, name: &str, carry_mask: Wire) {
    builder.assert_zero(name, builder.shr(carry_mask, 63));
}

struct NoteWires {
    amount: Wire,
    nonce_words: [Wire; 8],
    commitment_words: [Wire; 8],
}

struct NoteWitness {
    amount: u64,
    nonce: [u8; 32],
}

fn add_note(builder: &CircuitBuilder) -> NoteWires {
    let amount = builder.add_witness();
    let nonce_words = std::array::from_fn(|_| builder.add_witness());
    let commitment_words = std::array::from_fn(|_| builder.add_inout());

    let amount_hi = builder.shr(amount, 32);
    let amount_lo = builder.band(amount, builder.add_constant_64(u32::MAX as u64));
    let mut preimage_words = Vec::with_capacity(11);
    preimage_words.push(builder.add_constant_64(u32::from_be_bytes(NOTE_DOMAIN) as u64));
    preimage_words.push(amount_hi);
    preimage_words.push(amount_lo);
    preimage_words.extend(nonce_words);

    let computed_commitment = sha256_fixed(builder, &preimage_words, 44);
    for (index, (computed, public)) in computed_commitment
        .iter()
        .zip(commitment_words.iter())
        .enumerate()
    {
        builder.assert_eq(format!("note_commitment_{index}"), *computed, *public);
    }

    NoteWires {
        amount,
        nonce_words,
        commitment_words,
    }
}

fn commitment(amount: u64, nonce: &[u8; 32]) -> [u32; 8] {
    let mut preimage = [0u8; 44];
    preimage[..4].copy_from_slice(&NOTE_DOMAIN);
    preimage[4..12].copy_from_slice(&amount.to_be_bytes());
    preimage[12..].copy_from_slice(nonce);
    let digest = Sha256::digest(preimage);
    std::array::from_fn(|index| {
        u32::from_be_bytes(
            digest[index * 4..index * 4 + 4]
                .try_into()
                .expect("fixed digest"),
        )
    })
}

fn note_witness(amount: u64) -> Result<NoteWitness, getrandom::Error> {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce)?;
    Ok(NoteWitness { amount, nonce })
}

fn fill_note(
    wires: &NoteWires,
    note: &NoteWitness,
    witness: &mut binius_frontend::WitnessFiller<'_>,
) {
    witness[wires.amount] = Word(note.amount);

    for (wire, bytes) in wires.nonce_words.iter().zip(note.nonce.chunks_exact(4)) {
        witness[*wire] =
            Word(u32::from_be_bytes(bytes.try_into().expect("four-byte chunk")) as u64);
    }

    for (wire, word) in wires
        .commitment_words
        .iter()
        .zip(commitment(note.amount, &note.nonce))
    {
        witness[*wire] = Word(word as u64);
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let invalid_balance = std::env::args().any(|arg| arg == "--invalid-balance");
    let builder = CircuitBuilder::new();
    let notes: Vec<NoteWires> = (0..4).map(|_| add_note(&builder)).collect();
    let fee = builder.add_inout();

    let (input_sum, input_carry) = builder.iadd(notes[0].amount, notes[1].amount);
    assert_no_u64_overflow(&builder, "input_sum_no_overflow", input_carry);
    let (outputs_sum, output_carry) = builder.iadd(notes[2].amount, notes[3].amount);
    assert_no_u64_overflow(&builder, "output_sum_no_overflow", output_carry);
    let (outputs_and_fee, fee_carry) = builder.iadd(outputs_sum, fee);
    assert_no_u64_overflow(&builder, "fee_sum_no_overflow", fee_carry);
    builder.assert_eq("input_equals_outputs_and_fee", input_sum, outputs_and_fee);

    let circuit = builder.build();
    let note_values = [
        note_witness(80)?,
        note_witness(if invalid_balance { 39 } else { 40 })?,
        note_witness(100)?,
        note_witness(19)?,
    ];
    let mut witness = circuit.new_witness_filler();
    for (wires, note) in notes.iter().zip(note_values.iter()) {
        fill_note(wires, note, &mut witness);
    }
    witness[fee] = Word(FEE);
    circuit.populate_wire_witness(&mut witness)?;
    let witness = witness.into_value_vec();
    let constraint_system = circuit.constraint_system();
    constraint_system.verify(&witness)?;

    let setup_started = Instant::now();
    let verifier = ZKVerifier::<Sha256HashSuite>::setup(constraint_system.clone(), 1)?;
    let prover = ZKProver::<OptimalPackedB128, Sha256HashSuite>::setup(&verifier)?;
    let setup_time = setup_started.elapsed();

    let prove_started = Instant::now();
    let mut prover_transcript = ProverTranscript::new(StdChallenger::default());
    prover.prove(&witness, rand::rng(), &mut prover_transcript)?;
    let proof = prover_transcript.finalize();
    let prove_time = prove_started.elapsed();

    let verify_started = Instant::now();
    let mut verifier_transcript = VerifierTranscript::new(StdChallenger::default(), proof.clone());
    verifier.verify(witness.inout(), &mut verifier_transcript)?;
    verifier_transcript.finalize()?;
    let verify_time = verify_started.elapsed();

    println!("Binius64 pinned revision: 487127b4af96f5d0c0bf2c960fcd0c706ef13b11");
    println!("Proof accepted: inputs = outputs + fee");
    println!("Setup: {setup_time:?}");
    println!("Prove: {prove_time:?}");
    println!("Verify: {verify_time:?}");
    println!("Proof bytes: {}", proof.len());
    println!("Public words: {}", witness.inout().len());
    println!("AND constraints: {}", constraint_system.n_and_constraints());
    Ok(())
}
