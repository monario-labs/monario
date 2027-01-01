use binius_frontend::{CircuitBuilder, Wire};

const MLKEM_Q: u64 = 3329;
const PRF_ETA2_BYTES: usize = 128;
const PRF_ETA2_WORDS: usize = PRF_ETA2_BYTES / 8;
const POLY_COEFFICIENTS: usize = 256;

/// Convert an ML-KEM-768 `PRF_2` output into canonical `Z_3329` CBD coefficients.
///
/// The input is the 128-byte SHAKE256 output packed little-endian into sixteen
/// 64-bit wires. Each coefficient consumes four consecutive bits.
pub fn cbd_eta2(builder: &CircuitBuilder, prf_output: &[Wire]) -> [Wire; POLY_COEFFICIENTS] {
    assert_eq!(
        prf_output.len(),
        PRF_ETA2_WORDS,
        "eta-2 PRF output must contain 128 bytes"
    );

    let zero = builder.add_constant_64(0);
    let one = builder.add_constant_64(1);
    let modulus = builder.add_constant_64(MLKEM_Q);
    let sign_bit = builder.add_constant_64(1_u64 << 63);
    std::array::from_fn(|coefficient| {
        let word = prf_output[coefficient / 16];
        let shift = (coefficient % 16) * 4;
        let nibble = builder.band(
            builder.shr(word, shift as u32),
            builder.add_constant_64(0x0f),
        );
        let x = builder.iadd_32(
            builder.band(nibble, one),
            builder.band(builder.shr(nibble, 1), one),
        );
        let y = builder.iadd_32(
            builder.band(builder.shr(nibble, 2), one),
            builder.band(builder.shr(nibble, 3), one),
        );
        let (difference, borrow) = builder.isub_bin_bout(x, y, zero);
        let wrapped_residue = builder.iadd(difference, modulus).0;
        builder.select(builder.band(borrow, sign_bit), wrapped_residue, difference)
    })
}

#[cfg(test)]
mod tests {
    use binius_core::word::Word;
    use binius_frontend::CircuitBuilder;

    use super::{MLKEM_Q, POLY_COEFFICIENTS, PRF_ETA2_BYTES, PRF_ETA2_WORDS, cbd_eta2};

    fn reference_cbd_eta2(input: &[u8; PRF_ETA2_BYTES]) -> [u16; POLY_COEFFICIENTS] {
        std::array::from_fn(|index| {
            let byte = input[index / 2];
            let nibble = (byte >> ((index % 2) * 4)) & 0x0f;
            let x = (nibble & 1).count_ones() + ((nibble >> 1) & 1).count_ones();
            let y = ((nibble >> 2) & 1).count_ones() + ((nibble >> 3) & 1).count_ones();
            let difference = x as i32 - y as i32;
            difference.rem_euclid(MLKEM_Q as i32) as u16
        })
    }

    #[test]
    fn eta2_cbd_matches_reference_for_every_coefficient() {
        for seed in [0_u8, 1, 0x5a, 0xff] {
            let input = std::array::from_fn(|index| seed.wrapping_add((index * 37) as u8));
            let expected = reference_cbd_eta2(&input);
            let builder = CircuitBuilder::new();
            let input_wires = (0..PRF_ETA2_WORDS)
                .map(|_| builder.add_witness())
                .collect::<Vec<_>>();
            let coefficients = cbd_eta2(&builder, &input_wires);
            let outputs = coefficients
                .iter()
                .enumerate()
                .map(|(index, coefficient)| {
                    let public = builder.add_inout();
                    builder.assert_eq(format!("coefficient_{index}"), *coefficient, public);
                    public
                })
                .collect::<Vec<_>>();
            let circuit = builder.build();
            let mut witness = circuit.new_witness_filler();
            for (wire, chunk) in input_wires.iter().zip(input.chunks(8)) {
                let mut word = [0; 8];
                word[..chunk.len()].copy_from_slice(chunk);
                witness[*wire] = Word(u64::from_le_bytes(word));
            }
            for (wire, expected) in outputs.iter().zip(expected) {
                witness[*wire] = Word(u64::from(expected));
            }
            circuit.populate_wire_witness(&mut witness).unwrap();
            circuit
                .constraint_system()
                .verify(&witness.into_value_vec())
                .unwrap();
        }
    }

    #[test]
    fn eta2_cbd_rejects_a_mutated_coefficient() {
        let input = [0x5a; PRF_ETA2_BYTES];
        let builder = CircuitBuilder::new();
        let input_wires = (0..PRF_ETA2_WORDS)
            .map(|_| builder.add_witness())
            .collect::<Vec<_>>();
        let coefficients = cbd_eta2(&builder, &input_wires);
        let outputs = coefficients
            .iter()
            .enumerate()
            .map(|(index, coefficient)| {
                let public = builder.add_inout();
                builder.assert_eq(format!("coefficient_{index}"), *coefficient, public);
                public
            })
            .collect::<Vec<_>>();
        let circuit = builder.build();
        let mut witness = circuit.new_witness_filler();
        for (wire, chunk) in input_wires.iter().zip(input.chunks(8)) {
            let mut word = [0; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            witness[*wire] = Word(u64::from_le_bytes(word));
        }
        for (wire, expected) in outputs.iter().zip(reference_cbd_eta2(&input)) {
            witness[*wire] = Word(u64::from(expected));
        }
        circuit.populate_wire_witness(&mut witness).unwrap();
        witness[outputs[0]] = Word((witness[outputs[0]].as_u64() + 1) % MLKEM_Q);
        assert!(
            circuit
                .constraint_system()
                .verify(&witness.into_value_vec())
                .is_err()
        );
    }
}
