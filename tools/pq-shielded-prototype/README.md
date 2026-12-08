# Monario shielded proof circuit experiment

This separate Cargo package is a non-consensus feasibility prototype pinned to
Binius64 revision `487127b4af96f5d0c0bf2c960fcd0c706ef13b11`. It proves in zero
knowledge that four SHA-256 note commitments open to amounts satisfying
`input_1 + input_2 = output_1 + output_2 + fee`, with overflow rejected.
Amounts and 32-byte note nonces remain private; the four commitments and fee
are public. Nonces come from the operating system CSPRNG.

This is **not a valid Monario transaction or a consensus implementation**. The
`MNR1` commitment format is only a test relation. The circuit does not prove
spend-key authorization, derive or check nullifiers, prove note membership in
an authenticated chain state, validate recipients, or enforce network rules.
Without nullifiers, it cannot prevent double spending. It must not be used to
hold or move funds.

Run the balanced proof and verifier:

```powershell
cargo +1.99.1 run --locked --manifest-path tools/pq-shielded-prototype/Cargo.toml
```

The deliberately imbalanced witness must fail the circuit constraint check:

```powershell
cargo +1.99.1 run --locked --manifest-path tools/pq-shielded-prototype/Cargo.toml -- --invalid-balance
```

The proof uses Binius64's SHA-256 Merkle suite and `log_inv_rate = 1`. Reported
times are a local feasibility measurement from the development profile on one
Windows x64 host; they are not security parameters or production performance
claims. Review [the project-wide PQ assessment](../../docs/post-quantum-readiness.md)
before using these results.

## Spend authorization and membership slice

The `spend-membership` binary separately proves knowledge of a spend secret,
opens a note commitment to its hidden amount, derives a deterministic
nullifier, and proves inclusion under a public SHA-256 Merkle root. The
prototype tree depth is four solely to keep this experiment bounded; it does not
match Monario's current tree or a production tree. On the same host/profile, a
valid run measured about 0.86 s setup, 1.07 s proving, 1.70 s verification, a
370,640-byte proof, 24 public words, and 4,723 AND constraints.

```powershell
cargo +1.99.1 run --locked --manifest-path tools/pq-shielded-prototype/Cargo.toml --bin spend-membership
```

These negative witnesses must fail before proof generation:

```powershell
cargo +1.99.1 run --locked --manifest-path tools/pq-shielded-prototype/Cargo.toml --bin spend-membership -- --wrong-secret
cargo +1.99.1 run --locked --manifest-path tools/pq-shielded-prototype/Cargo.toml --bin spend-membership -- --invalid-membership
```

This is not linked to the separate balance circuit and does not establish
nullifier uniqueness in chain state, recipient/transaction binding, note
encryption or scanning, reorg behavior, a production-depth tree, or security
against malicious circuits. The constructions are independent toy relations,
not a transaction proof. No Monario consensus or wallet code uses them.
