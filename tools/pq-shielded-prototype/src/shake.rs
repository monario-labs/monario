use binius_core::word::Word;
use binius_frontend::{CircuitBuilder, Wire};

const SHAKE128_RATE_BYTES: usize = 168;
const SHAKE256_RATE_BYTES: usize = 136;
const SHA3_256_RATE_BYTES: usize = 136;
const SHA3_512_RATE_BYTES: usize = 72;

/// Compute SHAKE128 in a circuit for a fixed input and output length.
pub fn shake128_fixed(
    builder: &CircuitBuilder,
    message: &[Wire],
    len_bytes: usize,
    output_bytes: usize,
) -> Vec<Wire> {
    keccak_sponge_fixed(
        builder,
        message,
        len_bytes,
        output_bytes,
        SHAKE128_RATE_BYTES,
        0x1f,
    )
}

/// Compute SHAKE256 in a circuit for a fixed input and output length.
///
/// Message and output bytes are packed little-endian into 64-bit wires. The
/// caller must provide one input wire per eight message bytes, rounded up.
pub fn shake256_fixed(
    builder: &CircuitBuilder,
    message: &[Wire],
    len_bytes: usize,
    output_bytes: usize,
) -> Vec<Wire> {
    keccak_sponge_fixed(
        builder,
        message,
        len_bytes,
        output_bytes,
        SHAKE256_RATE_BYTES,
        0x1f,
    )
}

/// Compute SHA3-256 in a circuit for a fixed input length.
pub fn sha3_256_fixed(builder: &CircuitBuilder, message: &[Wire], len_bytes: usize) -> [Wire; 4] {
    keccak_sponge_fixed(builder, message, len_bytes, 32, SHA3_256_RATE_BYTES, 0x06)
        .try_into()
        .expect("SHA3-256 has a fixed 32-byte output")
}

/// Compute SHA3-512 in a circuit for a fixed input length.
pub fn sha3_512_fixed(builder: &CircuitBuilder, message: &[Wire], len_bytes: usize) -> [Wire; 8] {
    keccak_sponge_fixed(builder, message, len_bytes, 64, SHA3_512_RATE_BYTES, 0x06)
        .try_into()
        .expect("SHA3-512 has a fixed 64-byte output")
}

fn keccak_sponge_fixed(
    builder: &CircuitBuilder,
    message: &[Wire],
    len_bytes: usize,
    output_bytes: usize,
    rate_bytes: usize,
    domain_suffix: u8,
) -> Vec<Wire> {
    assert_eq!(
        message.len(),
        len_bytes.div_ceil(8),
        "message wire count must match the fixed byte length"
    );
    if output_bytes == 0 {
        return Vec::new();
    }

    let rate_words = rate_bytes / 8;
    let block_count = (len_bytes + 1).div_ceil(rate_bytes);
    let padded_words = block_count * rate_words;
    let mut padded = Vec::with_capacity(padded_words);
    if len_bytes.is_multiple_of(8) {
        padded.extend_from_slice(message);
        padded.push(builder.add_constant(Word(domain_suffix as u64)));
    } else {
        padded.extend_from_slice(&message[..message.len() - 1]);
        let trailing_bytes = len_bytes % 8;
        let mask = (1_u64 << (trailing_bytes * 8)) - 1;
        let suffix = (domain_suffix as u64) << (trailing_bytes * 8);
        padded.push(builder.bxor(
            builder.band(message[message.len() - 1], builder.add_constant(Word(mask))),
            builder.add_constant(Word(suffix)),
        ));
    }

    let zero = builder.add_constant(Word::ZERO);
    padded.resize(padded_words, zero);
    let final_word = padded_words - 1;
    padded[final_word] = builder.bxor(
        padded[final_word],
        builder.add_constant(Word(0x80_u64 << 56)),
    );

    let mut state = [zero; 25];
    for block in padded.chunks(rate_words) {
        for (index, word) in block.iter().enumerate() {
            state[index] = builder.bxor(state[index], *word);
        }
        binius_circuits::keccak::permutation::keccak_f1600(builder, &mut state);
    }

    let output_words = output_bytes.div_ceil(8);
    let mut output = Vec::with_capacity(output_words);
    while output.len() < output_words {
        let take = (output_words - output.len()).min(rate_words);
        output.extend_from_slice(&state[..take]);
        if output.len() < output_words {
            binius_circuits::keccak::permutation::keccak_f1600(builder, &mut state);
        }
    }
    if !output_bytes.is_multiple_of(8) {
        let valid_bytes = output_bytes % 8;
        let mask = (1_u64 << (valid_bytes * 8)) - 1;
        let last = output.len() - 1;
        output[last] = builder.band(output[last], builder.add_constant(Word(mask)));
    }
    output
}

#[cfg(test)]
mod tests {
    use binius_core::word::Word;
    use binius_frontend::CircuitBuilder;
    use sha3::{Digest, Sha3_256, Sha3_512};
    use shake::{ExtendableOutput, Shake128, Shake256, Update, XofReader};

    use super::{sha3_256_fixed, sha3_512_fixed, shake128_fixed, shake256_fixed};

    fn verify_shake(input: &[u8], output_bytes: usize, use_128: bool) {
        let mut expected = vec![0; output_bytes];
        if use_128 {
            let mut hasher = Shake128::default();
            hasher.update(input);
            hasher.finalize_xof().read(&mut expected);
        } else {
            let mut hasher = Shake256::default();
            hasher.update(input);
            hasher.finalize_xof().read(&mut expected);
        }

        let builder = CircuitBuilder::new();
        let input_wires = (0..input.len().div_ceil(8))
            .map(|_| builder.add_witness())
            .collect::<Vec<_>>();
        let output_wires = if use_128 {
            shake128_fixed(&builder, &input_wires, input.len(), output_bytes)
        } else {
            shake256_fixed(&builder, &input_wires, input.len(), output_bytes)
        };
        let public_output = output_wires
            .iter()
            .enumerate()
            .map(|(index, computed)| {
                let public = builder.add_inout();
                builder.assert_eq(format!("output_{index}"), *computed, public);
                public
            })
            .collect::<Vec<_>>();
        let circuit = builder.build();
        let constraints = circuit.constraint_system();
        let mut witness = circuit.new_witness_filler();
        for (wire, chunk) in input_wires.iter().zip(input.chunks(8)) {
            let mut word = [0; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            witness[*wire] = Word(u64::from_le_bytes(word));
        }
        for (wire, chunk) in public_output.iter().zip(expected.chunks(8)) {
            let mut word = [0; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            witness[*wire] = Word(u64::from_le_bytes(word));
        }
        circuit.populate_wire_witness(&mut witness).unwrap();
        let actual = public_output
            .iter()
            .map(|wire| witness[*wire].as_u64())
            .collect::<Vec<_>>();
        constraints.verify(&witness.into_value_vec()).unwrap();
        for (actual_word, chunk) in actual.iter().zip(expected.chunks(8)) {
            let mut word = [0; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            assert_eq!(*actual_word, u64::from_le_bytes(word));
        }
    }

    fn verify_sha3(input: &[u8], use_256: bool) {
        let expected = if use_256 {
            Sha3_256::digest(input).to_vec()
        } else {
            Sha3_512::digest(input).to_vec()
        };
        let builder = CircuitBuilder::new();
        let input_wires = (0..input.len().div_ceil(8))
            .map(|_| builder.add_witness())
            .collect::<Vec<_>>();
        let output_wires = if use_256 {
            sha3_256_fixed(&builder, &input_wires, input.len()).to_vec()
        } else {
            sha3_512_fixed(&builder, &input_wires, input.len()).to_vec()
        };
        let public_output = output_wires
            .iter()
            .enumerate()
            .map(|(index, computed)| {
                let public = builder.add_inout();
                builder.assert_eq(format!("sha3_output_{index}"), *computed, public);
                public
            })
            .collect::<Vec<_>>();
        let circuit = builder.build();
        let constraints = circuit.constraint_system();
        let mut witness = circuit.new_witness_filler();
        for (wire, chunk) in input_wires.iter().zip(input.chunks(8)) {
            let mut word = [0; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            witness[*wire] = Word(u64::from_le_bytes(word));
        }
        for (wire, chunk) in public_output.iter().zip(expected.chunks(8)) {
            let mut word = [0; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            witness[*wire] = Word(u64::from_le_bytes(word));
        }
        circuit.populate_wire_witness(&mut witness).unwrap();
        constraints.verify(&witness.into_value_vec()).unwrap();
    }

    #[test]
    fn fixed_shake_matches_reference_across_rate_and_squeeze_boundaries() {
        for input_bytes in [0, 1, 7, 8, 135, 136, 137, 167, 168, 169, 272] {
            for output_bytes in [1, 32, 64, 135, 136, 137, 167, 168, 169, 300] {
                for use_128 in [true, false] {
                    verify_shake(&vec![input_bytes as u8; input_bytes], output_bytes, use_128);
                }
            }
        }
    }

    #[test]
    fn fixed_shake_matches_reference_for_mlkem_sized_inputs_and_squeezes() {
        verify_shake(&[0x53; 33], 768, false);
        verify_shake(&[0xa7; 1184], 32, true);
    }

    #[test]
    fn fixed_sha3_matches_reference_across_padding_boundaries() {
        for input_bytes in [0, 1, 7, 8, 71, 72, 73, 135, 136, 137, 1184] {
            let input = (0..input_bytes)
                .map(|index| (index % 251) as u8)
                .collect::<Vec<_>>();
            verify_sha3(&input, true);
            verify_sha3(&input, false);
        }
    }

    #[test]
    fn sha3_empty_message_matches_nist_known_answers() {
        let sha3_256 = Sha3_256::digest([]);
        let sha3_512 = Sha3_512::digest([]);
        assert_eq!(
            sha3_256
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            sha3_512
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6\
             15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        );
        verify_sha3(&[], true);
        verify_sha3(&[], false);
    }

    #[test]
    fn fixed_shake_constraints_reject_a_mutated_public_output() {
        let input = [0x42; 17];
        let mut expected = [0; 32];
        let mut hasher = Shake256::default();
        hasher.update(&input);
        hasher.finalize_xof().read(&mut expected);

        let builder = CircuitBuilder::new();
        let input_wires = std::array::from_fn::<_, 3, _>(|_| builder.add_witness());
        let computed = shake256_fixed(&builder, &input_wires, input.len(), expected.len());
        let public = std::array::from_fn::<_, 4, _>(|_| builder.add_inout());
        for (index, (computed, public)) in computed.into_iter().zip(public).enumerate() {
            builder.assert_eq(format!("output_{index}"), computed, public);
        }
        let circuit = builder.build();
        let constraints = circuit.constraint_system();
        let mut witness = circuit.new_witness_filler();
        for (wire, chunk) in input_wires.into_iter().zip(input.chunks(8)) {
            let mut word = [0; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            witness[wire] = Word(u64::from_le_bytes(word));
        }
        for (wire, chunk) in public.into_iter().zip(expected.chunks(8)) {
            let mut word = [0; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            witness[wire] = Word(u64::from_le_bytes(word));
        }
        circuit.populate_wire_witness(&mut witness).unwrap();
        witness[public[0]] = Word(witness[public[0]].as_u64() ^ 1);
        assert!(constraints.verify(&witness.into_value_vec()).is_err());
    }
}
