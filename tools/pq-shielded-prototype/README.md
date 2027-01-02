# Monario shielded proof circuit experiment

This separate Cargo package is a non-consensus feasibility prototype pinned to
Binius64 revision `487127b4af96f5d0c0bf2c960fcd0c706ef13b11`. It includes a
SHA-256 relation for note commitments, spend-key preimages, nullifiers, Merkle
membership, and balanced amounts. See the sections below for the exact limits
of each experiment.

**Experimental testnet only.** Default builds and the transparent v2 profile
reject this shielded format. Only the separately selected
`pq-testnet-shielded-v5` profile accepts it. The node process test below uses
its own validation profile, temporary databases and disposable keys. Never
fund these outputs.

## Two-node persistence test

Run from the repository root with the default Cargo target directories.

```powershell
cargo +1.99.1 build --locked --manifest-path tools/pq-shielded-prototype/Cargo.toml --bin spend-membership
cargo +1.96.1 test --locked -p monario-node --features pq-testnet --lib -- --exact mining::tests::pq_shielded_two_nodes_persist_deposit_private_spend_and_withdrawal --ignored --nocapture
```

Two independent test processes run the node, pinned PQ transport, mempool,
RandomX mining and SQLite chain store. The MPD4/MPS4/MPE5 test profile uses one rolling UTXO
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
| 6 | B withdraws two 21-atom notes into 41 transparent atoms and pays 1 fee | 40 |

Deposits pay a separate 10-atom funding fee. A domain-separated ML-DSA
signature binds the parent, encrypted record and proof. The proof checks
the public amount against the note commitment without publishing the
opening. Spends bind the current parent, payout and encrypted records.
The fixture derives keys from disposable seeds and scans canonical blocks
before spending. The receiving process exits without closing its SQLite handle after commit.
Both stores reopen at height 6 with balances 40 and 0.
On one store a heavier fork from height 5 removes the payout and restores
balances 40 and 42. The detached spend verifies again and the replacement
chain is reopened from disk.

## Opt-in v5 executable test

Build the helper above first. A separately compiled node with the
`pq-shielded-testnet` feature accepts a `pq-testnet-shielded-v5` manifest.
Use a disposable chain and a separate store with full block history, at least
900,000 transaction bytes and at least 1,064 script bytes. The v5 binary
checks the adjacent helper against a build-time SHA-256 pin at startup and
on each verification. The following PowerShell commands pin the local test
build only. They do not authenticate a release.

```powershell
$proof = 'tools/pq-shielded-prototype/target/debug/spend-membership.exe'
$env:MONARIO_PQ_VERIFIER_SHA256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $proof).Hash.ToLowerInvariant()
New-Item -ItemType Directory -Force target/debug | Out-Null
Copy-Item -LiteralPath $proof -Destination target/debug/spend-membership.exe
cargo +1.96.1 test --locked -p monario-node --features pq-shielded-testnet --test cli -- --exact executable_pq_shielded_v5_sync --ignored --nocapture
```

This executable test covers mining and peer synchronization. The six-block
test above uses two separate node workers with the same verifier and
disposable keys. It exercises the wallet library with both `pq-testnet` and
`pq-shielded-testnet` enabled. Rebuild `PoolHistory` from authenticated
canonical transactions after a fork. Deposit signing requires a distinct
change key. The caller must derive fresh internal change keys and supply a
trusted local prover. Never send private witnesses to a remote service.

**Do not launch.** This batch profile changes the consensus identifier.
Use new, isolated stores and recompute the validation profile. The public
testnet and standard release bundles have not been migrated.

Build the GUI, CLI and node with `pq-shielded-testnet` and the same
`MONARIO_PQ_VERIFIER_SHA256`. Install the pinned helper alongside the
executables. Select a matching v5 source. Receive can reserve a private
index (`pq-address --type private`). Send uses transparent funds by default.
Selecting shielded funds sets `--private-funds` with a one-atom fee.
The wallet submits bound bytes to the local inbox. Confirm separately
on the active chain. A queued transaction might never be mined.

* The first reward bootstraps the shared pool. Deposits use one mature
  transparent input and require fresh change. Private transfers consume one
  note and create two encrypted outputs, including positive private change.
* MPE5 withdraws one whole note. MPB5 withdraws two to four whole notes
  from one account across receiving and change addresses. The payout must
  equal their sum less one atom. Selection
  checks all singles and searches at most 128 notes and 8,256 partial sums
  per account. It can miss a combination. Nullifiers are sorted. The proof
  checks the aggregate without publishing each input value.
* The GUI pipes the PQ recipient and amount to the wallet over stdin.
  A private transfer randomizes the position of its payment and change
  before encryption. Neither measure hides the public shape of a transaction.
  Public deposits, payouts, timing, transaction type, input count and a
  small anonymity set still allow correlation. Pool updates serialize.
  Private spends are tied to the pool parent and have no height expiry.
  Stale or interrupted payments can leave reservations requiring review.
* Receive lists unspent outputs with their canonical height and confirmations.
  The encrypted cache stores the scanned tip, UTXO set, global note position
  and owned unspent note metadata keyed by nullifier. The scanner follows
  validated descendants from that tip. A disconnected tip, changed receiver
  range, cache miss or explicit rescan requires replay from the root. Large
  snapshots above 512 MiB are skipped. Chain opening and transaction construction
  can still replay history and reverify proofs. Supply sufficient external and
  internal ranges after seed recovery.
* Each proof process has a fresh working directory, restricted environment,
  two Rayon threads, bounded pipe data and a 60-second deadline. Windows
  restricts the job to one process and 2 GiB of committed process memory.
  Linux and macOS cap CPU time and file descriptors and disable core dumps
  and regular file growth. Linux also caps address space at 3 GiB, disables
  dumpability and sets no-new-privileges. The Linux helper prestarts Rayon
  and applies a synchronized syscall allowlist before reading the witness.
  macOS requests a deny-by-default sandbox. For Windows proof and verification
  modes the launcher starts a fresh AppContainer without capabilities, passes
  only standard handles and ties worker lifetime to the launcher job. The
  container can still use its own profile and resources with applicable ACLs.
  A hard termination can leave a disposable profile behind. The launcher and
  OS remain trusted. The helper sees secret witnesses and must
  be trusted. Independent proof and privacy reviews remain outstanding.

### Local GUI payment test

Build the pinned helper first, copy it beside the node and wallet in
`target/debug`, and set `MONARIO_PQ_VERIFIER_SHA256` to its verified SHA-256
before compiling both commands. Use the same target directory for both.

```sh
cargo +1.96.1 build --locked -p monario-wallet-cli -p monario-node --features pq-shielded-testnet --bins
cargo +1.96.1 test --locked -p monario-wallet-gui --features pq-shielded-testnet --lib -- pq_gui_payments --ignored --nocapture
```

For a native Send window use the same setup and run
`cargo +1.96.1 test --locked -p monario-wallet-gui --features pq-shielded-testnet --test native-payments -- --run-payments`.
It uses a disposable wallet and drives the payment handlers between rendered
frames. It requires a desktop or a virtual display and runs on the main thread.

The ignored test drives the GUI action handlers in a separate test process.
It uses a disposable wallet, real CLI executables and one local mining node
without peers. It waits for normal reward maturity and checks mined receipts
and private balances for shielding, transparent transfer, private transfer
and a two-note withdrawal. On this Windows x64 host it passed in 508.32 seconds.
It does not drive desktop clicks or test relay. The separate two-node test
exercises synchronization and a withdrawal reorg.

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

The following deliberate counterexample demonstrates the remaining output
encryption gap. It alters a recipient ciphertext **before** calculating the
public bundle digest and generating the proof. Verification succeeds because
the circuit binds the digest but does not prove the ML-KEM/HPKE encryption
relation. The receiver then rejects the output. This mode is a security test,
not a valid spend or a workaround.

```powershell
cargo +1.99.1 run --locked --manifest-path tools/pq-shielded-prototype/Cargo.toml --bin spend-membership -- --prove-mismatched-recipient-ciphertext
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

`src/mlkem.rs` now includes `encapsulation_g`, which circuit-computes FIPS 203
`SHA3-512(m || SHA3-256(ek))` for an ML-KEM-768 public-key input and 32-byte
encapsulation seed. Its unit test checks a generated valid key and rejects
mutated key, seed, and derived-output values. It does not check canonical key
encoding, perform K-PKE encryption, bind a KEM ciphertext, or close the output
ciphertext gap above.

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
