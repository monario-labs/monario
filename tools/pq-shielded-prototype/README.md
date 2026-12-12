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
RandomX mining and SQLite chain store. The MPD4/MPS4 test profile uses one rolling UTXO
initialized by the first reward. Each transition consumes the current pool
output. Its 1,064-byte script holds a depth-32 commitment frontier, a leaf
count and a sparse SHA-256 nullifier root. A spend supplies a 256-level
non-membership path. Both nodes verify locally.

| Block | Test operation | Pool atoms |
| --- | --- | ---: |
| 1 | Mine transparent reward | 0 |
| 2 | Deposit 42 to wallet A | 42 |
| 3 | Deposit 42 to wallet B in the same pool | 84 |
| 4 | A spends 42 into 20 and 21, paying 1 fee | 83 |
| 5 | B spends 42 into 20 and 21, paying 1 fee | 82 |
| 6 | B spends 21 into 5 and 5, withdrawing 10 and paying 1 fee | 71 |

Deposits pay a separate 10-atom funding fee. A domain-separated ML-DSA
signature binds the parent, encrypted record and proof. The proof checks
the public amount against the note commitment without publishing the
opening. Spends bind the current parent, payout and encrypted records.
The fixture derives keys from disposable seeds and scans canonical blocks
before spending. Both stores reopen at height 6 with balances 45 and 26.
On one store a heavier fork from height 5 removes the payout and restores
balances 40 and 42. The detached spend verifies again and the replacement
chain is reopened from disk.

**Do not activate this profile.** Pool updates serialize and proofs become
stale when the parent changes. The test uses one transparent funder.
Public amounts, timing and a tiny anonymity set can still link transfers.
Each spend needs two positive outputs, so a complete exit is unsupported.
Scanning requires the full canonical history and the correct receiver key.
The local proof subprocess handles test secrets and lacks production resource
and secret-lifetime controls. Crash recovery, authenticated expiry, independent
proof and privacy review, and production node and wallet integration remain
open. The CLI, GUI and existing testnet do not enable this verifier.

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
