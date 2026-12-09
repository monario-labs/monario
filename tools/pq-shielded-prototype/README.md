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

The `spend-membership` binary proves a single one-input/two-output transaction
relation: the input note opens to a hidden amount and spend secret, the
nullifier is derived from that note and chain profile, the input commitment
belongs to a depth-32 SHA-256 Merkle tree, two output commitments open to hidden
amounts under the same profile, and `input = output_1 + output_2 + fee` with
overflow rejected. The chain profile, fee, nullifier, output commitments, and
tree root are public. Note recovery checks the profile-bound commitment. A
Windows x64 run measured 0.95 s setup, 1.28 s proving, 1.82 s verification, a
385,776-byte proof, 41 public words, and 27,334 AND constraints with the pinned
Binius64 revision. This tree uses SHA-256 and does not match Monario's current
Orchard tree hash or encoding.

```powershell
cargo +1.99.1 run --locked --manifest-path tools/pq-shielded-prototype/Cargo.toml --bin spend-membership
```

Invalid witness mutations must fail before proof generation:

```powershell
cargo +1.99.1 run --locked --manifest-path tools/pq-shielded-prototype/Cargo.toml --bin spend-membership -- --wrong-secret
cargo +1.99.1 run --locked --manifest-path tools/pq-shielded-prototype/Cargo.toml --bin spend-membership -- --invalid-membership
cargo +1.99.1 run --locked --manifest-path tools/pq-shielded-prototype/Cargo.toml --bin spend-membership -- --invalid-balance
cargo +1.99.1 run --locked --manifest-path tools/pq-shielded-prototype/Cargo.toml --bin spend-membership -- --mutate-public-nullifier
cargo +1.99.1 run --locked --manifest-path tools/pq-shielded-prototype/Cargo.toml --bin spend-membership -- --mutate-public-profile
```

The public-claim mutation cases generate a valid proof, change one public
nullifier or chain-profile word before verification, and require the verifier
to reject it. Profile separation is also used when deriving note commitments
and nullifiers, and is authenticated as note-encryption context. This exercises
statement binding in the pinned library for this circuit; it is not a
substitute for upstream review, cryptanalysis, or a consensus audit.

The relation remains a prototype, not a valid transaction or selected
cryptographic design. It does not establish global nullifier uniqueness in
chain state, recipient/ciphertext binding, transaction expiry, ledger reorg
behavior, compatibility with Monario's deployed private-pool format, or
security against malicious circuits. The spend preimage scheme, SHA-256 tree,
and Binius64 setup parameters require independent cryptographic review. No
Monario consensus or wallet code uses this circuit.

## Isolated encrypted-note recovery experiment

`src/note_encryption.rs` adds a single-shot HPKE experiment using ML-KEM-768,
SHAKE128, and ChaCha20-Poly1305. Its fixed-width experimental note opening
contains an amount, secret, and rho. The profile id, output index, and note
commitment are authenticated as associated data; recovery recomputes and checks
the commitment. The unit test rejects a wrong key, wrong profile, wrong output
index, changed commitment, and modified ciphertext. The `spend-membership`
demo also encrypts and recovers both actual output openings from its valid proof
witness and checks they match the same commitment formula.

```powershell
cargo +1.99.1 test --locked --manifest-path tools/pq-shielded-prototype/Cargo.toml
```

This is only an encryption and local consistency experiment. It does not define
a production Monario address, prove to a verifier that a ciphertext encrypts
the note committed by a transaction, support wallet scanning/key derivation, or
integrate with consensus. The selected HPKE ML-KEM extension follows a draft
and the crate has not received a paid audit. Do not use these routines for real
funds.

## Isolated full-key receiver address

`src/pq_address.rs` encodes an ML-KEM-768 public key (1,184 bytes), full
32-byte profile id, and version in a network-prefixed Base64URL address. It is
1,639 characters, uses a domain-separated 8-byte SHA-256 checksum, and validates
the network, exact profile, length, checksum, version, and public-key encoding
on decode. Tests cover round-trip, wrong network/profile, checksum mutation,
zero profile, and malformed public-key length.

This is a prototype-only address format. Its length requires QR or copy/paste;
the checksum detects accidental changes but does not authenticate the address.
It is not compatible with Monario's current 90-character address parser or
existing transparent/Pallas address types, and must not be used for real funds.
