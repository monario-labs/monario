use binius_frontend::{Circuit, CircuitBuilder, CircuitStat};
use monario_pq_shielded_prototype::shake::{sha3_512_fixed, shake256_fixed};

fn report_sha3_g_cost() {
    const INPUT_BYTES: usize = 64;

    let builder = CircuitBuilder::new();
    let input = (0..INPUT_BYTES.div_ceil(8))
        .map(|_| builder.add_witness())
        .collect::<Vec<_>>();
    let digest = sha3_512_fixed(&builder, &input, INPUT_BYTES);
    for (index, computed) in digest.into_iter().enumerate() {
        let public = builder.add_inout();
        builder.assert_eq(format!("g_output_{index}"), computed, public);
    }

    let circuit = builder.build();
    print_stats("ML-KEM G = SHA3-512(m || H(ek)), 64-byte input", &circuit);
}

fn report_prf_cost() {
    const INPUT_BYTES: usize = 33;
    const OUTPUT_BYTES: usize = 128;

    let builder = CircuitBuilder::new();
    let input = (0..INPUT_BYTES.div_ceil(8))
        .map(|_| builder.add_witness())
        .collect::<Vec<_>>();
    let output = shake256_fixed(&builder, &input, INPUT_BYTES, OUTPUT_BYTES);
    for (index, computed) in output.into_iter().enumerate() {
        let public = builder.add_inout();
        builder.assert_eq(format!("prf_output_{index}"), computed, public);
    }

    let circuit = builder.build();
    print_stats(
        "ML-KEM PRF₂ = SHAKE256(seed || nonce), 128-byte output",
        &circuit,
    );
}

fn print_stats(label: &str, circuit: &Circuit) {
    println!("{label}");
    println!("{}", CircuitStat::collect(&circuit));
}

fn main() {
    report_sha3_g_cost();
    report_prf_cost();
}
