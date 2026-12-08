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
