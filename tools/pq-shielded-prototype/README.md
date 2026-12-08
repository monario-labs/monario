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

## Unified transaction relation experiment

The `spend-membership` binary now proves a single one-input/two-output
transaction relation: the input note opens to a hidden amount and a spend
secret, the nullifier is derived from that note, the input commitment belongs
to a depth-32 SHA-256 Merkle tree, two output commitments open to hidden amounts,
and `input = output_1 + output_2 + fee` with overflow rejected. The fee,
nullifier, output commitments, and tree root are public. On the same
host/profile, a valid run measured 0.97 s setup, 1.21 s proving, 1.97 s
verification, a 385,776-byte proof, 33 public words, and 27,323 AND constraints.
This tree uses SHA-256 and does not match Monario's current Orchard tree hash or
encoding.

```powershell
cargo +1.99.1 run --locked --manifest-path tools/pq-shielded-prototype/Cargo.toml --bin spend-membership
```

Each deliberately invalid witness must fail before proof generation:

```powershell
cargo +1.99.1 run --locked --manifest-path tools/pq-shielded-prototype/Cargo.toml --bin spend-membership -- --wrong-secret
cargo +1.99.1 run --locked --manifest-path tools/pq-shielded-prototype/Cargo.toml --bin spend-membership -- --invalid-membership
cargo +1.99.1 run --locked --manifest-path tools/pq-shielded-prototype/Cargo.toml --bin spend-membership -- --invalid-balance
```

The relation remains a prototype, not a valid transaction or selected
cryptographic design. It does not establish global nullifier uniqueness in
chain state, recipient/transaction binding, encrypted note recovery, ledger
reorg behavior, compatibility with Monario's deployed private-pool format, or
security against malicious circuits. The spend preimage scheme, SHA-256 tree,
and Binius64 setup parameters require independent cryptographic review. No
Monario consensus or wallet code uses this circuit.

## Isolated encrypted-note recovery experiment

`src/note_encryption.rs` adds a separate single-shot HPKE experiment using
ML-KEM-768, SHAKE128, and ChaCha20-Poly1305. It encrypts opaque note bytes to a
receiver public key. The profile id, output index, and note commitment are
authenticated as associated data. The test checks receiver-key serialization,
successful recovery, and rejection of a wrong key, wrong profile, wrong output
index, changed commitment, and modified ciphertext.

```powershell
cargo +1.99.1 test --locked --manifest-path tools/pq-shielded-prototype/Cargo.toml
```

This is only an encryption primitive smoke test. It does not define a Monario
address, bind ciphertexts to the Binius proof, support scanning or key
derivation, or integrate with consensus. The selected HPKE ML-KEM extension and
encoding are experimental and do not claim interoperability or protocol
stability. Do not use these routines for real funds.
