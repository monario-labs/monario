use binius_frontend::{CircuitBuilder, Wire};

const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// Build one ChaCha20 block from 32-bit little-endian key and nonce words.
pub fn chacha20_block(
    builder: &CircuitBuilder,
    key: &[Wire; 8],
    counter: Wire,
    nonce: &[Wire; 3],
) -> [Wire; 16] {
    for word in key.iter().chain(nonce).chain(std::iter::once(&counter)) {
        builder.assert_zero("chacha20_input_is_u32", builder.shr(*word, 32));
    }

    let initial: [Wire; 16] = std::array::from_fn(|index| match index {
        0..=3 => builder.add_constant_64(u64::from(CONSTANTS[index])),
        4..=11 => key[index - 4],
        12 => counter,
        13..=15 => nonce[index - 13],
        _ => unreachable!(),
    });
    let mut state = initial;
    for _ in 0..10 {
        quarter_round(builder, &mut state, 0, 4, 8, 12);
        quarter_round(builder, &mut state, 1, 5, 9, 13);
        quarter_round(builder, &mut state, 2, 6, 10, 14);
        quarter_round(builder, &mut state, 3, 7, 11, 15);
        quarter_round(builder, &mut state, 0, 5, 10, 15);
        quarter_round(builder, &mut state, 1, 6, 11, 12);
        quarter_round(builder, &mut state, 2, 7, 8, 13);
        quarter_round(builder, &mut state, 3, 4, 9, 14);
    }
    std::array::from_fn(|index| builder.iadd_32(state[index], initial[index]))
}

/// XOR the first 40 plaintext bytes with a ChaCha20 block, packed little-endian.
pub fn chacha20_xor_40(
    builder: &CircuitBuilder,
    stream_block: &[Wire; 16],
    plaintext: &[Wire; 5],
) -> [Wire; 5] {
    std::array::from_fn(|index| {
        let stream = builder.bxor(
            stream_block[index * 2],
            builder.shl(stream_block[index * 2 + 1], 32),
        );
        builder.bxor(plaintext[index], stream)
    })
}

fn quarter_round(
    builder: &CircuitBuilder,
    state: &mut [Wire; 16],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
) {
    state[a] = builder.iadd_32(state[a], state[b]);
    state[d] = builder.rotl32(builder.bxor(state[d], state[a]), 16);
    state[c] = builder.iadd_32(state[c], state[d]);
    state[b] = builder.rotl32(builder.bxor(state[b], state[c]), 12);
    state[a] = builder.iadd_32(state[a], state[b]);
    state[d] = builder.rotl32(builder.bxor(state[d], state[a]), 8);
    state[c] = builder.iadd_32(state[c], state[d]);
    state[b] = builder.rotl32(builder.bxor(state[b], state[c]), 7);
}

#[cfg(test)]
mod tests {
    use binius_core::word::Word;
    use binius_frontend::{CircuitBuilder, Wire};

    use super::{chacha20_block, chacha20_xor_40};

    #[test]
    fn block_matches_rfc_8439_section_2_3_2() {
        let key_bytes: [u8; 32] = std::array::from_fn(|index| index as u8);
        let nonce_bytes = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let expected_bytes = [
            0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20,
            0x71, 0xc4, 0xc7, 0xd1, 0xf4, 0xc7, 0x33, 0xc0, 0x68, 0x03, 0x04, 0x22, 0xaa, 0x9a,
            0xc3, 0xd4, 0x6c, 0x4e, 0xd2, 0x82, 0x64, 0x46, 0x07, 0x9f, 0xaa, 0x09, 0x14, 0xc2,
            0xd7, 0x05, 0xd9, 0x8b, 0x02, 0xa2, 0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9,
            0xcb, 0xd0, 0x83, 0xe8, 0xa2, 0x50, 0x3c, 0x4e,
        ];
        let expected = expected_bytes
            .chunks_exact(4)
            .map(|chunk| u32::from_le_bytes(chunk.try_into().unwrap()))
            .collect::<Vec<_>>();
        let plaintext_bytes: [u8; 40] = std::array::from_fn(|index| (index as u8).wrapping_mul(19));
        let expected_ciphertext: [u8; 40] =
            std::array::from_fn(|index| plaintext_bytes[index] ^ expected_bytes[index]);
        let builder = CircuitBuilder::new();
        let key = std::array::from_fn(|_| builder.add_witness());
        let counter = builder.add_witness();
        let nonce = std::array::from_fn(|_| builder.add_witness());
        let block = chacha20_block(&builder, &key, counter, &nonce);
        let plaintext = std::array::from_fn(|_| builder.add_witness());
        let ciphertext = chacha20_xor_40(&builder, &block, &plaintext);
        let public: [Wire; 16] = block.map(|computed| {
            let output = builder.add_inout();
            builder.assert_eq("chacha20_public_block", computed, output);
            output
        });
        let ciphertext_public = ciphertext.map(|computed| {
            let output = builder.add_inout();
            builder.assert_eq("chacha20_public_ciphertext", computed, output);
            output
        });
        let circuit = builder.build();
        let mut witness = circuit.new_witness_filler();
        for (wire, bytes) in key.iter().zip(key_bytes.chunks_exact(4)) {
            witness[*wire] = Word(u64::from(u32::from_le_bytes(bytes.try_into().unwrap())));
        }
        witness[counter] = Word(1);
        for (wire, bytes) in nonce.iter().zip(nonce_bytes.chunks_exact(4)) {
            witness[*wire] = Word(u64::from(u32::from_le_bytes(bytes.try_into().unwrap())));
        }
        for (wire, chunk) in plaintext.iter().zip(plaintext_bytes.chunks_exact(8)) {
            witness[*wire] = Word(u64::from_le_bytes(chunk.try_into().unwrap()));
        }
        for (wire, expected) in public.iter().zip(expected.iter().copied()) {
            witness[*wire] = Word(u64::from(expected));
        }
        for (wire, chunk) in ciphertext_public
            .iter()
            .zip(expected_ciphertext.chunks_exact(8))
        {
            witness[*wire] = Word(u64::from_le_bytes(chunk.try_into().unwrap()));
        }
        circuit.populate_wire_witness(&mut witness).unwrap();
        let values = witness.into_value_vec();
        circuit.constraint_system().verify(&values).unwrap();
        let mut tampered = circuit.new_witness_filler();
        for (wire, bytes) in key.iter().zip(key_bytes.chunks_exact(4)) {
            tampered[*wire] = Word(u64::from(u32::from_le_bytes(bytes.try_into().unwrap())));
        }
        tampered[counter] = Word(1);
        for (wire, bytes) in nonce.iter().zip(nonce_bytes.chunks_exact(4)) {
            tampered[*wire] = Word(u64::from(u32::from_le_bytes(bytes.try_into().unwrap())));
        }
        for (wire, chunk) in plaintext.iter().zip(plaintext_bytes.chunks_exact(8)) {
            tampered[*wire] = Word(u64::from_le_bytes(chunk.try_into().unwrap()));
        }
        for (wire, expected) in public.iter().zip(expected.iter().copied()) {
            tampered[*wire] = Word(u64::from(expected));
        }
        for (wire, chunk) in ciphertext_public
            .iter()
            .zip(expected_ciphertext.chunks_exact(8))
        {
            tampered[*wire] = Word(u64::from_le_bytes(chunk.try_into().unwrap()));
        }
        circuit.populate_wire_witness(&mut tampered).unwrap();
        tampered[ciphertext_public[0]] = Word(tampered[ciphertext_public[0]].as_u64() ^ 1);
        assert!(
            circuit
                .constraint_system()
                .verify(&tampered.into_value_vec())
                .is_err()
        );
    }
}
