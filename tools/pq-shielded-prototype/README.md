# Monario shielded proof circuit experiment

This separate Cargo package is a non-consensus feasibility prototype pinned to
Binius64 revision `487127b4af96f5d0c0bf2c960fcd0c706ef13b11`. It includes a
SHA-256 relation for note commitments, spend-key preimages, nullifiers, Merkle
membership, and balanced amounts. See the sections below for the exact limits
of each experiment.

**Test fixtures only.** The shipped node rejects these transactions. The
separate node process test below uses its own validation profile, temporary
databases and disposable keys. Never fund these outputs.

## Two-node persistence test

Run from the repository root with the default Cargo target directories.

```powershell
cargo +1.99.1 build --locked --manifest-path tools/pq-shielded-prototype/Cargo.toml --bin spend-membership
cargo +1.96.1 test --locked -p monario-node --features pq-testnet --lib -- --exact mining::tests::pq_shielded_two_nodes_persist_deposit_private_spend_and_withdrawal --ignored --nocapture
```

Two independent test processes run the node, pinned PQ transport, mempool,
RandomX mining and SQLite chain store. The test verifier implements a bounded
pool as a rolling UTXO. Each replacement spends the preceding output, preserves
the pool ID, appends two commitments and records one spent nullifier. The proof
helper receives the validator's chain profile, reconstructed anchor, pool ID and
transaction record. Both nodes verify locally. No proof acceptance flag travels
over the network.

| Block | Test operation | Pool atoms |
| --- | --- | ---: |
| 1 | Mine transparent reward | 0 |
| 2 | Sign a deposit of 42 with ML-DSA under a distinct deposit domain, plus change and a separate 10-atom funding fee | 42 |
| 3 | Spend the deposited note into encrypted notes of 20 and 21, paying 1 fee | 41 |
| 4 | Spend the recovered 21 into two notes of 5, a transparent payout of 10 and 1 fee | 30 |

The public circuit debit includes the withdrawal and the one-atom fee. The
transcript binds the payout key, pool ID and encoded ciphertexts. The test
reopens both stores, compares tips, checks replay rejection and verifies an
ML-DSA spend of the payout without broadcasting that extra transaction.

This deliberately small profile **cannot launch**. Each deposit starts a
separate publicly traceable pool. The deposit discloses the key commitment
and rho. The two spends are generated together with temporary keys, and the
fixture rejects further spends, leaving the remaining 30 atoms inaccessible.
A shared persistent tree, wallet recovery and scanning, authenticated expiry,
bounded in-process verification, reorg and crash recovery tests, and
independent proof-system review remain open. The proof helper runs as a local
test subprocess and its fixed proof length depends on the pinned circuit.
The CLI, GUI and existing testnet profiles do not enable this verifier.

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

The `spend-membership` binary exercises a one-input/two-output transaction
relation: the input note opens to a hidden amount and spend-secret preimage; the
nullifier is derived from that preimage and chain profile; the input commitment
belongs to a depth-32 SHA-256 Merkle tree; two output commitments bind hidden
amounts to receiver-provided spend-key commitments; and
`input = output_1 + output_2 + fee` with overflow rejected. The chain profile,
fee, nullifier, output commitments, and tree root are public. Receiver spend
secrets are generated independently from ML-KEM encryption keys; the sender
uses only their public commitments and cannot choose the spend preimages. The
valid input witness uses a receiver-generated preimage, and the binary encrypts
and recovers both output openings and confirms their local commitment values.
This tree uses SHA-256 and does not match Monario's current Orchard tree hash
or encoding.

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
cargo +1.99.1 run --locked --manifest-path tools/pq-shielded-prototype/Cargo.toml --bin spend-membership -- --mutate-output-ciphertext
cargo +1.99.1 run --locked --manifest-path tools/pq-shielded-prototype/Cargo.toml --bin spend-membership -- --mutate-output-commitment
```

The fixture starts with one synthetic note, reconstructs the public statement
from the chain context and encoded outputs, and verifies two chained spends.
The second spends the note decrypted by the other recipient at leaf 2. Each
step rejects replay, restores an in-memory snapshot and reapplies the verified
spend. This does not exercise persistent node storage or a network.

The wallet and fixture share the experimental nullifier encoding
`SHA256(MNF2 || profile || spend_secret || input_commitment || position_be32)`.
The circuit takes position bits from the membership path, leaf level first.
The previous MNF1 used the public spend-key commitment and sender-known rho,
allowing the sender to predict the identifier. MNF2 requires the private
preimage and separates identical commitments at different positions.
`--wrong-position`, `--wide-secret` and `--zero-output` must fail witness checks.
The wallet interoperability test exchanges encrypted records in both directions.

The public-claim mutation cases generate a valid proof, change one public
nullifier or chain-profile word before verification, and require the verifier
to reject it. Profile separation is also used when deriving note commitments
and nullifiers, and is authenticated as note-encryption context. This exercises
statement binding in the pinned library for this circuit; it is not a
substitute for upstream review, cryptanalysis, or a consensus audit.

Each encrypted output now has a strict version-1 fixed-width encoding (2,353
bytes): a 32-byte commitment, two 1,088-byte ML-KEM-768 encapsulations, a
56-byte recipient ciphertext, and an 88-byte outgoing-view ciphertext. Decode
rejects unknown versions, truncation, trailing bytes, and invalid fixed-width
framing. The proof's public statement includes a
domain-separated digest of the canonical bytes for both outputs. The
`--mutate-output-ciphertext` case
changes one ciphertext, recomputes the public digest as a transaction verifier
would, and requires the existing proof to fail verification. This prevents
post-proof output substitution; it does **not** prove that HPKE ciphertexts
decrypt to the note openings in the proof. A receiver still checks that locally.
The verifier simulation also decodes the output records and sources the public
commitments from those records. `--mutate-output-commitment` changes a decoded
commitment and its public input/digest together; the proof must still reject it.

The relation remains a prototype, not a valid transaction or selected
cryptographic design. It does not establish global nullifier uniqueness in
chain state, prove that encrypted note ciphertexts encode the exact committed
output openings, validate recipients, enforce transaction expiry, cover ledger
reorg behavior, match Monario's deployed private-pool format, or provide
security against malicious circuits. The sender can still create ciphertext
that fails receiver-side commitment checking because that relation is not
proved. The spend preimage scheme, SHA-256 tree, and Binius64 setup parameters
require independent cryptographic review. Only the isolated node test uses this circuit for validation.

## Isolated encrypted-note recovery experiment

`src/note_encryption.rs` adds a single-shot HPKE experiment using ML-KEM-768,
SHAKE128, and ChaCha20-Poly1305. Its fixed-width note opening contains an
amount and rho. A separate receiver-generated spend-secret preimage is
represented in the address by its SHA-256 commitment; it is never included in
the sender's recipient ciphertext. A separate outgoing-view key receives a
second ciphertext containing the same note opening and spend-key commitment.
`encrypt_output` constructs both ciphertexts against one note commitment. The
profile id, output index, and note commitment are authenticated as associated
data; both recovery paths recompute and check the commitment. Tests reject a
wrong key, wrong profile, wrong output index, changed commitment, modified
ciphertext, and an outgoing ciphertext containing an inconsistent opening.
The `spend-membership` demo exercises both recipient and sender recovery.

```powershell
cargo +1.99.1 test --locked --manifest-path tools/pq-shielded-prototype/Cargo.toml
```

This is only an encryption and local consistency experiment. The transaction
proof does not prove that a ciphertext encrypts the note committed by a
transaction; as in established shielded designs, the recipient must reject any
decryption whose note does not match that commitment. It does not define a
production Monario address, support wallet scanning/key derivation or durable
outgoing-view-key storage, or integrate with consensus. The selected HPKE
ML-KEM extension follows a draft and the crate has not received an independent
audit. Do not use these routines for real funds.

## Isolated full-key receiver address

`src/pq_address.rs` encodes an ML-KEM-768 public key (1,184 bytes), a 32-byte
spend-key commitment, full 32-byte profile id, and version in a network-prefixed
Base64URL address. It is 1,681 characters, uses a domain-separated 8-byte
SHA-256 checksum, and validates the network, exact profile, length, checksum,
version, nonzero spend-key commitment, and public-key encoding on decode. Tests
cover round-trip, wrong network/profile, checksum mutation, zero profile,
zero spend-key commitment, and malformed public-key length.

This is a prototype-only address format. Its length requires QR or copy/paste;
the checksum detects accidental changes but does not authenticate the address.
It is not compatible with Monario's current 90-character address parser or
existing transparent/Pallas address types, and must not be used for real funds.
