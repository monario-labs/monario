# Monario post-quantum readiness and migration plan

## Executive finding

Monario is **not post-quantum secure today**. A sufficiently capable fault-tolerant
quantum computer running Shor's algorithm could break the elliptic-curve discrete
logarithm assumptions used by transparent secp256k1 spending and by the current
Ironwood shielded protocol. This is a protocol-wide migration, not a dependency
upgrade or a wallet-only patch.

The existing Ironwood note format is a useful migration hook: note contents can
be checked against their commitment during a future recovery protocol. It does
not make today's Ironwood spends, proofs, commitments, or encryption quantum
secure. This distinction is documented by the upstream Ironwood design.

This document records a code audit and a staged design direction. It does not
activate a fork, choose a final proof system, or claim a delivery date. No
consensus change should be merged until the protocol choices below have public
specification, independent cryptographic review, test vectors, and a coordinated
activation plan.

## Scope of the code audit

The audit covered consensus and wallet code, node transport, chain identity,
address encoding, mining, wallet encryption, and the pinned crypto dependencies
in the workspace as of the audited branch.

| Area | Current construction | Quantum impact |
|---|---|---|
| Transparent spend authorization | secp256k1 ECDSA, P2PKH/P2SH scripts, BIP32 secp256k1 wallet keys | Shor breaks the discrete-log assumption. Hashing a public key in P2PKH delays exposure until spend, but does not protect coins after public-key revelation or against other protocol weaknesses. |
| Private spend authorization | Orchard-family RedPallas/Pallas signatures | Shor breaks the curve discrete-log assumption. |
| Private commitments and proof | Pallas-based commitments and Halo2/IPA proof verification | Not post-quantum; soundness/binding depend on elliptic-curve assumptions. |
| Private note encryption and addresses | Orchard-shaped Pallas transmission keys and note encryption | Elliptic-curve key agreement is vulnerable; recorded ciphertext may be exposed later. |
| Ironwood note recoverability | v3 note content-derived commitment randomness | Helps a future recovery proof establish genuine note contents; it is not a PQ spend or proof system. |
| P2P/pool/scan transport | Noise XX with X25519, ChaCha20-Poly1305, SHA-256 | X25519 is Shor-vulnerable. ChaCha20 and SHA-256 have generic quantum speedups, not Shor breaks. Recorded traffic confidentiality needs a PQ/hybrid key-establishment migration. |
| Node/service/finality authorization | Ed25519 transport/service identities and secp256k1 service controls/finality pins | Curve signatures are Shor-vulnerable. Separate local trust pins from consensus authorization, but migrate both. |
| Wallet storage | Argon2id, XChaCha20-Poly1305, HMAC/SHA-2 | No known Shor break. Grover gives a generic quadratic search speedup; preserve high-entropy keys and review security margins. |
| Hashes and identifiers | SHA-256, BLAKE2b-256, HASH160, Merkle commitments | Not Shor-vulnerable. Quantum search reduces preimage security; collision security also has a generic quantum reduction. Review digest size, domains, tree rules, and long-term security margin as part of any new protocol. |
| Proof of work | RandomX | Not a public-key discrete-log construction. Quantum search may accelerate idealized search quadratically; memory-hard execution changes practical economics but does not prove immunity. Reassess difficulty/attack economics rather than describe it as quantum-proof. |

The main consensus touchpoints include `crates/v6` transaction verification,
`crates/chain` service authorization and chain rules, `crates/wallet` key
derivation and scanning, `crates/address` receiver formats, and
`crates/node/src/transport/encrypted.rs` Noise transport. The current v6 verifier
accepts transparent ECDSA scripts and Ironwood/Orchard-family proof bundles.

## Standards and design evidence

- NIST FIPS 204 standardizes ML-DSA for digital signatures and states it is
  believed secure against large-scale quantum adversaries. NIST currently lists
  minor errata for a future correction; implementations must track the standard
  and errata rather than pinning an unchecked draft.
- NIST FIPS 205 standardizes SLH-DSA, a stateless hash-based signature derived
  from SPHINCS+. It provides a hash-based alternative with different signature
  size and performance tradeoffs from ML-DSA.
- NIST FIPS 203 standardizes ML-KEM for establishing shared secrets. A KEM is
  not a signature scheme and does not replace transaction authorization.
- NIST IR 8547 (October 2026) sets transition timelines for federal use of
  quantum-vulnerable signatures: deprecated after 2030 and disallowed after
  2035. This is not a Monario deadline, but it reinforces that migration needs
  to precede a future quantum break rather than react to one.
- The Zcash post-quantum design work is explicitly a proposal with multiple
  proof and commitment candidates; no design decision has been adopted there.
  Monario must not copy a research candidate into consensus as if it were a
  production-ready standard.
  Its current comparative study covers lattice commitments (including Akita),
  hash-based FRI/STARK-style systems, and hybrid constructions, while flagging
  open zero-knowledge and performance questions. It is a useful review method,
  not a ready-to-integrate private-pool implementation.

## Recommended migration direction

### Candidate comparison and first executable experiment (7 December 2026)

There is still no reviewed drop-in replacement for Monario's Orchard-shaped
pool. Three research directions are relevant, with different maturity and
state-model tradeoffs:

| Candidate | Fit | Evidence and limitation |
|---|---|---|
| MatRiCT+ | Closest of these candidates to Monario's UTXO-style private payments: a lattice-based RingCT design with linkable spends and hidden amounts. | Peer-reviewed at IEEE S&P 2022; its paper reports 2–18x shorter proofs and 3–11x faster execution than its MatRiCT predecessor, depending on transaction shape. It still needs a full mapping to Monario's receiver, nullifier, commitment, balance, fee, and wallet-scanning rules. Those paper benchmarks are not Monario measurements. |
| Lether | Account-based private balances; can coexist conceptually with a transparent UTXO pool, but changes the private state model. | ACM CCS 2026 reports an evaluated artifact and sub-second proof generation/verification, with proofs around 51 KB in its described typical transaction. Account refresh and an account-based state model make it a larger protocol redesign. |
| Epoch (Shielded Labs) | New design effort for a high-throughput post-quantum shielded pool, exploring binary-field multi-chiplet R1CS with Flock batching. | Announced 25 November 2026 and still in its first circuit-design phase. The team had not yet chosen between a hash-based STARK and lattice-based SNARK; its expected proof-size figures are estimates, not a completed construction or benchmark. |

MatRiCT+ remains a useful paper-level comparator, not a selected production
protocol or a drop-in shielded pool. Its published construction is ring-based;
it does not supply Monario's note recovery, pool-wide membership, address
derivation, or wallet-scanning rules. I inspected the authors' public source at
commit `b24f3176d2db15ca55d91c8c9cbe1cef201c5d2d`. It is a BSD Zero Clause
licensed C benchmark for anonymity sets 1/10, 1/20, and 1/50, and its README
requires XKCP. The source does not pin an XKCP revision or provide a reproducible
dependency setup. I reproduced its `n10` benchmark in WSL2 x86_64 with GCC
15.2.0, using XKCP commit `79847d2922fff4470ca640dfa9de4fd9ea8be43a` and its
reference Keccak implementation. Across 100 rounds, all 100 verifications
returned success. Median and p95 TSC-cycle counts were 989,469 and 1,193,084
for setup, 754,969,357 and 3,791,763,502 for spend, and 32,479,757 and
33,446,205 for verification. The benchmark's `cpucycles()` reads the timestamp
counter, so these are host-specific cycle counts, not wall-clock or Monario
payment timings. The build used a reference Keccak implementation and is not
the paper's optimized platform benchmark. This reproduction establishes that
the published sample executable can be built and its verification path can
succeed. It does not establish a secure Monario integration, complete ledger
semantics, wallet recovery, or production suitability. Lether's authors report
an ACM artifact, but that artifact has not been reproduced here. Epoch is a
promising new research stream to monitor, not deployable protocol code.

### Research update (11 December 2026): open full-privacy protocol discussion

The Monero Research Lab opened a public discussion proposing a path toward a
fully post-quantum private pool. The thread discusses recursive FRI/STARK-style
proofs, hash-based spend authorization inside proofs, membership proofs, and
candidate key-exchange and commitment constructions. It is an open research
discussion, not a selected protocol, reviewed specification, or deployable
implementation. The post describes hidden SPHINCS+ spend authorization inside a
recursive STARK, with hash commitments, public nullifiers, and a balance
constraint. It estimates transaction proofs in the hundreds of kilobytes and
wallet scanning at about 5 ms per on-chain transaction; these are proposal
estimates, not reproduced benchmarks. Its proposed receive-key exchange pairs
classical X448 with the much less established MIKE isogeny construction, and the
authors describe address linkability and large transaction payloads as tradeoffs.

The same discussion includes substantive objections from reviewers: maturity of
the proposed Poseidon instantiation, proving hash-based multisignature checks,
and relying on MIKE as a long-term key-exchange primitive. These objections are
not cryptanalytic breaks, but they identify assumptions that need a clear,
independent answer before adoption. In particular, Monario should not inherit an
isogeny-based receive-key dependency just because it appears in a PQ proposal;
compare standardized ML-KEM and hash-based alternatives, including their
ciphertext sizes, wallet-scanning behavior, and proof-circuit costs.

The proposal is useful as a checklist for a complete private transaction
relation: spend authorization, note membership, unique nullifiers, output
commitments and recoverable encrypted notes, and amount conservation must be
bound together. Monario's Binius64 experiment currently proves only a subset of
that relation and uses a prototype SHA-256 tree. Neither it nor the Monero
discussion establishes a drop-in protocol, a safe migration for existing
Ironwood funds, or a mainnet-ready performance/security profile. Keep the
shielded experiment out of consensus until those gaps have a reviewed design,
reproducible benchmarks, and adversarial test vectors.

### Research update (1 January 2027): verifiable encryption for recipient recovery

The MPC-in-the-Head verifiable-encryption construction by Takahashi and
Zaverucha is a directly relevant research direction for the unresolved output
ciphertext relation. Its transform replaces commitments to hidden witness
shares with public-key encryptions, while the proof checks the witness relation.
The authors explain that soundness requires the encryption ciphertext to be a
binding commitment to its plaintext, not only a confidential envelope. Their
paper analyzes the required undeniability property and discusses
Fujisaki–Okamoto conversions for statistically correct lattice encryption.

The authors' public implementation, pinned here for evaluation at commit
`206a938abdfdf00e9a8f5168e5a37150a961a221`, instantiates Helium-AES with an
AVX2 PQClean Kyber implementation. Its example verifiably encrypts an AES key
while proving the key's relation to a public AES plaintext/ciphertext pair. The
paper reports approximately 22 KB proofs, 13 KB ciphertexts, about 67 ms for
proving and verification, and under 1 ms for decryption in its shortest-size
parameter set. These are the authors' AES-VE measurements on their stated
platform, not Monario measurements. The implementation is a research example,
uses pre-standard Kyber rather than FIPS 203 ML-KEM, and has no demonstrated
Monario note or balance relation.

I reproduced the pinned source build in WSL2 Ubuntu 26.04 with GCC 15.2.0 and
CMake 4.2.3. NTL 11.5.1 was built from the archive included by the authors,
using the installed GMP 6.3.0. The repository's NTL finder located the headers
but did not propagate their include directory to its test targets, so the
temporary build supplied that include flag explicitly. The upstream CTest suite
then passed all 46 cases, including its three parameterized prove/verify/
compress/decrypt cases and Kyber/PKE round trips, in 156.45 seconds. This
reproduces the sample implementation and its tests only. No upstream source was
copied into Monario, and the run does not establish ML-KEM FIPS 203 compatibility
or a valid shielded-note relation.

This result changes the research path for the known mismatch gap, but it does
not close it. A candidate note relation must jointly bind the private note
opening to the public note commitment, bind the recipient-encrypted recovery
material to that exact opening, bind any outgoing-view ciphertext to the same
opening, and preserve amount conservation, nullifier uniqueness, and profile
separation. A composed proof must account for the MPC-in-the-Head Fiat–Shamir
transform and its quantum random-oracle assumptions, the exact FIPS 203 ML-KEM
variant and ciphertext binding property, and the combined soundness and
zero-knowledge of the note relation. The proof must also be checked against
malformed ciphertexts, alternate decryptions, ciphertext substitutions, and
recovery after wallet restore and chain reorganization.

I reran Monario's deliberate ciphertext-substitution counterexample locally on
Windows with the pinned Rust toolchain:

```powershell
cargo +1.99.1 run --locked --manifest-path tools/pq-shielded-prototype/Cargo.toml --bin spend-membership -- --prove-mismatched-recipient-ciphertext
```

It exited successfully with
`Counterexample confirmed: the proof verified, but the receiver rejected its
encrypted output`. This is an expected reproduction of the vulnerability, not
a passing security property. CI runs the same adversarial mode so regressions
in this known gap remain visible.

The immediate prototype task is to evaluate whether a standardized-ML-KEM
verifiable-encryption component can be composed with the existing hash-based
note relation without leaking the note opening. The authors' AES example cannot
be adopted as-is because its plaintext is public and its relation is not a
shielded transaction. Keep the current Binius64 profile and the research
implementation out of consensus until a composed relation has an executable
adversarial test suite, independent cryptographic review, reproducible resource
measurements, and an explicit migration design.

Sources: [Takahashi and Zaverucha, IACR Communications in Cryptology 1(1),
2024](https://cic.iacr.org/p/1/1/3), [full paper, ePrint 2021/1704](https://eprint.iacr.org/2021/1704.pdf),
and [authors' implementation at the pinned commit](https://github.com/akiratk0355/verenc-mpcith/tree/206a938abdfdf00e9a8f5168e5a37150a961a221).

### Follow-up (1 January 2027): evaluate an existing ML-KEM circuit

The LF Decentralized Trust Zeto repository contains a Circom example that
implements SHA3-512-based ML-KEM encapsulation and K-PKE encryption
([`mlkem.circom`](https://github.com/LFDT-Paladin/zeto/blob/main/zkp/circuits/lib/kyber/mlkem.circom),
[`kyber.circom`](https://github.com/LFDT-Paladin/zeto/blob/main/zkp/circuits/lib/kyber/kyber.circom)).
This is relevant evidence that the encryption relation can be expressed in a
general-purpose arithmetic circuit. It is not a reusable Monario component:
the circuit specializes Kyber parameters and key material, while Monario needs
to prove encryption to an arbitrary recipient public key and separately bind
the resulting KEM secret to the note-AEAD ciphertext and note commitment. It
also uses a different circuit/proof toolchain from the current Binius64
prototype. Porting it would require a fresh implementation, exact FIPS 203
cross-checks, key-binding analysis, and a new performance/security review.

The immediate evaluation gate is therefore a minimal arbitrary-key ML-KEM-768
encapsulation circuit with public recipient key and ciphertext, plus negative
tests for changing either public value after witness generation. The next
composition must bind the derived shared secret to the exact note-AEAD key and
nonce schedule, then bind the AEAD ciphertext and tag to the note opening and
commitment. Until those tests pass in the selected proof system, the existing
recipient-ciphertext counterexample remains a consensus-blocking vulnerability.

### Follow-up (1 January 2027): define the complete encryption relation

FIPS 203 standardizes ML-KEM as a KEM. Its encapsulation takes a 32-byte random
input, derives the shared secret and encryption randomness, then invokes its
internal K-PKE encryption to produce the encapsulation ciphertext. The note
payload is encrypted separately with symmetric authenticated encryption. A
consensus proof therefore has to tie the ML-KEM encapsulation ciphertext, its
derived key, the note AEAD ciphertext and tag, and the committed note opening
together. Proving only a ciphertext digest or a KEM ciphertext's presence does
not do this. The FIPS 203 publication page also records an identified issue
pending a future revision, so the exact errata must be resolved before freezing
a consensus encoding.

The 2017 one-shot lattice verifiable-encryption paper is another candidate to
review, but its scheme is Ring-LWE-specific, proves short linear relations, and
relaxes what decryption is guaranteed to recover. Its reported 9 KB proof and
ciphertext are for a proof-of-plaintext-knowledge example, not for ML-KEM or a
shielded note relation. It must not be presented as a direct drop-in. The LaZer
repository is also a research library whose documented build requires Linux
x86-64 with AVX-512 and AES instructions. The repository does not supply a
demonstrated FIPS 203 plus note-AEAD relation. That is not an acceptable
cross-platform production dependency for Monario nodes and wallets as they
currently target Windows, Linux and macOS.

The implementation gate is now specific: prototype and benchmark a proof of
the exact FIPS 203 ML-KEM encapsulation plus note-AEAD relation, then compose it
with the note-commitment, amount-conservation and nullifier relation. Do not
change consensus until a verifier can reject independently mutated KEM bytes,
AEAD ciphertext, AEAD tag, output commitment and note values, while valid
wallet-generated ciphertexts remain recoverable on each supported platform.

### Research update: Hekate ML-KEM chiplet (reviewed at `5ec19a2`)

Oumuamua Labs' Hekate repository and `hekate-pqc` documentation now describe
zero-knowledge ML-KEM pipelines. The ML-KEM sender example proves FIPS 203
encapsulation and AES-256-CTR encryption and publishes the encapsulation key
hash, KEM ciphertext, plaintext, nonce, and symmetric ciphertext. The ML-KEM
768 figures shown by the project's documentation are 170 ms proving, 14.9 ms
verification, about 1.1 MiB proof size, and 147 MiB peak memory. These are
upstream reported figures, not measurements reproduced on Monario's toolchain.
This is a materially more relevant circuit component than the current
hand-built Binius prototype.

It is not a production dependency for Monario yet. The repository labels itself
under aggressive development, explicitly says not to deploy to mainnet, and
states it has not been independently audited. The ML-KEM chiplet is AGPL-3.0-only
with commercial licensing available, which needs a project licensing review
before adoption. Its security page gives a default proof security level of 128
bits, below the security target of ML-KEM-768 itself. The example's plaintext
is public, so it does not directly prove a shielded note relation. Its trace
generation also takes encapsulation randomness as a witness and says that
uniform sampling is the caller's responsibility. In the inspected revision,
the prover implementation is a signed binary behind an open FFI shim, and the
project says no public x86-64 prover build exists. That prevents reproducing
the reported ML-KEM performance on Monario's Windows and x86-64 Linux test
hosts and prevents a complete independent review of prover code. These
conditions must be resolved in an integrated statement and independent review.

The source was fetched and inspected at commit
`5ec19a20662bbe2b7add0b53e8b2b8f9b06558eb`. The next evaluation is a throwaway,
out-of-tree prototype pinned to that exact Hekate revision. It must first
reproduce the documented ML-KEM-768 sender
statement and figures. Then it must keep the note opening private and publish
only the receiver key commitment, KEM ciphertext, note commitment, and AEAD
ciphertext. Adversarial cases must mutate the receiver key, KEM ciphertext,
AEAD nonce, AEAD ciphertext, authentication tag, and note commitment after
proof generation and be rejected by the verifier. No Hekate code or dependency
is added to consensus until reproducible cross-platform tests, licensing
approval, soundness review, and independent audit are complete.

### Research update: open zkVM route for a complete relation

RISC Zero is another candidate for the composed relation because its
documentation describes both composite and succinct receipts as zero-knowledge
STARKs built with DEEP-ALI and FRI, and its supported installation targets
include x86-64 Linux and arm64 macOS. In principle, a small guest can execute a
standards-validated ML-KEM encapsulation, note AEAD encryption, and commitment
calculation, then publish the KEM ciphertext, AEAD ciphertext, and commitment
while keeping the note and encapsulation randomness private. This could avoid
hand-writing the complete ML-KEM circuit, but this use has not been prototyped
or benchmarked for Monario.

Only the STARK receipt path is relevant to this PQ evaluation. RISC Zero also
offers a Groth16 receipt, which uses an elliptic-curve SNARK and cannot be
treated as post-quantum. The STARK path still requires an explicit security
analysis of its concrete parameters, Fiat-Shamir transform in the quantum
random-oracle model, hash assumptions, and witness zero-knowledge. The official
proof-system material describes Fiat-Shamir with HMAC-SHA-256, so a classical
STARK label alone does not establish quantum soundness. The published audit
summary lists protocol and implementation reviews from 2023-2024, but those
reports do not review Monario's guest program or establish the security of a
new shielded relation. A prototype must pin a released RISC Zero revision,
inspect the relevant reports and advisories, and use only STARK receipts for
the transaction statement. This is a candidate for a measured, out-of-tree
experiment, not a selected consensus dependency.

As a local baseline, I ran the current `spend-membership` binary three times
with Rust 1.99.1 on Windows. Each invocation generated and verified two chained
proofs. Across six proof instances, median prove time was 1.08 seconds and
median verify time was 1.88 seconds. Each proof was 385,776 bytes with 26,612
AND constraints. This circuit links the spend secret, nullifier, depth-32
membership and note commitments, but it does not prove ML-KEM or note-AEAD
correctness. These results are not estimates of the completed transaction cost
and do not support a production performance claim.

### Follow-up (1 January 2027): FIPS 203 sponge-circuit microcost

The prototype now exposes fixed-length SHA3-256, SHA3-512, SHAKE128 and
SHAKE256 circuits from a library module. The SHA3 circuits pass NIST empty
message known-answer checks and reference comparisons across padding boundaries.
The `sponge-cost` command measures two secret-dependent ML-KEM-768 hash steps
from FIPS 203: `G(m || H(ek))` as SHA3-512 over 64 bytes, and one
`PRF_2(seed, nonce)` as SHAKE256 over 33 bytes with a 128-byte output. Under
the pinned Binius64 revision on Windows with Rust 1.99.1, the first circuit
uses 2,752 gates and 583 AND constraints; the PRF circuit uses 2,759 gates and
592 AND constraints. The cost harness binds each digest to public output wires
and treats every input byte as a witness, so its G statement is a primitive
microbenchmark rather than the exact public/secret input split of an ML-KEM
encapsulation proof. Three prove/verify runs per circuit produced a
349,056-byte proof each. Median prove/verify times were 0.780/1.214 seconds
for G and 0.787/1.270 seconds for PRF₂. Setup is excluded from these timings.

These are sponge-only circuit counts and timings, not transaction proof
measurements.
They exclude K-PKE polynomial sampling/arithmetic and encoding, ML-KEM key and
ciphertext relations, HPKE key scheduling, ChaCha20-Poly1305 note encryption,
note commitment, spend/nullifier and amount-conservation composition. In
particular, they do not close the known ciphertext-substitution gap and do not
justify activating this relation in consensus. Reproduce with
`cargo +1.99.1 run --locked --manifest-path tools/pq-shielded-prototype/Cargo.toml --bin sponge-cost`.

The prototype now composes the two FIPS 203 hash steps as
`mlkem::encapsulation_g`: SHA3-256 over the full 1,184-byte ML-KEM-768 public
key, then SHA3-512 over the 32-byte encapsulation seed and that digest. A unit
test compares the circuit against the SHA3 implementation using a generated
valid ML-KEM key and rejects mutations to the key, seed, or derived output.
This is constraint-system validation, not a generated zero-knowledge proof.
The circuit does not check the public-key modulus encoding, perform K-PKE
encryption, or bind the derived values to a public KEM ciphertext. It is a
tested hash-schedule component only.

The same harness now checks an RFC 8439 ChaCha20 block and a 40-byte note
ciphertext XOR relation. The circuit uses 1,036 gates and 336 AND constraints,
with a 348,944-byte proof. Across three release-mode runs on this Windows host,
median proving and verification took 0.480 and 0.690 seconds. This is a
primitive-only measurement. It excludes Poly1305 authentication, the key and
nonce derivation, ML-KEM encapsulation, and composition with the spend proof,
so it does not establish an end-to-end encrypted-note proof or close the
ciphertext-substitution gap.

The relation gap was re-exercised on Windows with
`cargo +1.99.1 run --release --locked --manifest-path tools/pq-shielded-prototype/Cargo.toml --bin spend-membership -- --prove-mismatched-recipient-ciphertext`.
It exited successfully after reporting that the proof verified but the
recipient rejected the encrypted output. This is an expected counterexample
mode, not a passing security test. The spend proof currently authenticates the
public encrypted-bundle digest without proving that the bundle decrypts to the
output-note openings used by the commitment relation.

### Follow-up (1 January 2027): constrained public bundle binding

The spend circuit now hashes the host-computed bundle digest with the
domain `MPB1` and constrains that result to an additional public digest. The
verifier recomputes the bundle digest from the serialized encrypted outputs,
then supplies both digests in the circuit's public input order. This prevents
replacing ciphertext bytes after a proof has been made while merely updating
the host-computed public digest. The `--mutate-output-ciphertext` path now
returns success only when verification rejects that post-proof mutation.

This binding does not establish valid encapsulation or AEAD encryption. A
prover can still create a proof around a malformed recipient ciphertext, as
demonstrated by `--prove-mismatched-recipient-ciphertext`. That mode continues
to verify and intentionally confirms the unresolved semantic gap. The change
is limited to the isolated prototype and does not authorize a consensus change.

Sources include [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final),
[One-Shot Verifiable Encryption from Lattices](https://eprint.iacr.org/2017/122.pdf),
and [LaZer](https://github.com/lazer-crypto/lazer).

The same harness now composes the 33-byte SHAKE256 PRF input with all 256
ML-KEM-768 `SamplePolyCBD₂` coefficients. The circuit matches a byte-level
reference for every coefficient, and a mutated public coefficient fails
constraint verification. On the same Windows host and toolchain, the composed
circuit uses 6,823 gates, 3,152 AND constraints, and 256 bit-multiplication
constraints. Its proof is 363,232 bytes, with median prove time 777 ms and
median verify time 1.229 s over three runs. These are prototype circuit costs
for one sampling step. The coefficients are public in this benchmark statement,
and the result does not cover the complete ML-KEM key-generation or encryption
relation, nor does it close the shielded ciphertext-substitution gap.

Shielded Labs' 25 November 2026 Epoch update describes a related binary-field
multi-chiplet R1CS direction with Flock batching, while explicitly leaving the
commitment choice between hash-based STARK and lattice-based SNARK open. This is
another research stream to monitor, not a selected dependency or ready-made
Monario implementation.

The Post-Quantum Zcash design work is useful current comparative research, not
an adopted protocol: its own site says no design has been selected and Kishu is
unimplemented. Its Ragu analysis also calls out open zero-knowledge/security
obligations. Do not describe that work as a ready-to-deploy shielded pool.

### Research update (8 December 2026): Akita is a component, not a pool

Akita's source is now public under Apache-2.0/MIT, and its upstream README
describes a lattice-based polynomial commitment scheme with a 169-bit quantum
Core-SVP target. The same README explicitly says that Akita has not had a
formal production audit, offers no backward-compatibility guarantees, and
provides no zero knowledge. Therefore, even if its commitment binding is
appropriate for a selected protocol, Akita alone cannot hide Monario note
witnesses or prove authorization, non-inflation, and nullifier correctness.
Do not add it as a replacement for Orchard's commitment tree or proof verifier
in consensus.

The current Post-Quantum Zcash proof-system frontier evaluates Akita as one
component among lattice- and hash-based designs. Its own model distinguishes
assumptions and integration effort; it marks some configurations' security
ledgers open. Kishu composes an Akita commitment with a separate arithmetization
and proof-carrying-data construction, and its documentation describes research
obligations and provisional, unreviewed optimizations. Those results are useful
for choosing isolated experiments, not evidence of a reviewed drop-in shielded
protocol. The specific next experiment should be to reproduce a complete
shielded-transaction benchmark from a public candidate implementation, then
independently check its exact hiding and soundness assumptions against
Monario's note-recovery, balance-conservation, nullifier, and reorg rules. Until
that work exists, keep the private-pool protocol unchanged and do not claim it
is quantum-resistant.

### Research update (8 December 2026): Binius64 ZK feasibility run

Binius64 is a maintained Rust proof-system implementation with explicit
zero-knowledge prover/verifier APIs and example circuits. Its design uses
transparent, hash-based commitments, which makes it a credible implementation
candidate to evaluate for a shielded proof circuit. It is not selected for
consensus: the upstream project is version 0.1, has no release series, and I
could not verify an independent audit of the full proof system. A public
client-side proving benchmark reports Binius64 configured at 96-bit security
and unaudited; that is below the target for a new production chain and needs
confirmation against the exact upstream revision and soundness model. The
authors' post-quantum claim and benchmark configuration are not a security
proof for Monario's eventual circuit.

I built the current upstream example checkout with Rust 1.99.1 and ran its
zero-knowledge XMSS multi-signature example with one signer. The example
generated and verified a proof in about 5.8 seconds end-to-end, with a 376 KiB
proof; the logged prove phase was 687 ms and the final verify phase 1.88 s.
The run uses the example's fixed seed, SHA-256 Merkle hash suite, development
profile with optimization level 1, no debug symbols, and no native PCLMUL
optimization. Windows compilation needed a temporary, local-only cfg guard in
the optional tracing profiler because it imports Unix-only `nix::sys` APIs; no
Monario or upstream checkout source was changed for that workaround. A separate
SHA-256 relation produced a 333 KiB proof. These are small example-circuit
measurements on one Windows host, not a Monario payment benchmark. The XMSS
relation demonstrates that this codebase can prove a hash-based signature
check; it does not implement SLH-DSA, the transaction balance equation, note
commitments, nullifiers, or wallet privacy rules.

The isolated package `tools/pq-shielded-prototype/` now contains a deliberately
small, non-consensus circuit experiment pinned to Binius64 commit
`487127b4af96f5d0c0bf2c960fcd0c706ef13b11`. It proves four SHA-256 note
commitment openings and checks `input_1 + input_2 = output_1 + output_2 + fee`
without `u64` overflow. Amounts and 32-byte nonces are private; commitments and
fee are public. On one Windows x64 host, the locked Rust 1.99.1 development
build reported setup 758 ms, proving 1.03 s, verification 1.48 s, a 349,168-byte
proof, 33 public words, and 1,463 AND constraints. The balanced witness
generated and verified; changing an input by one unit failed the balance
constraint. These are feasibility timings, not production benchmarks or
security parameters.

The balance-only executable remains a deliberately small example, not a
transaction format. A separate circuit below now combines spend authorization,
nullifier derivation, membership, and balance conservation as one feasibility
step. Neither isolated circuit is selected for consensus or usable for funds.
Do not put Binius64 into the default workspace or activate a chain profile
until the full relation, soundness margin, quantum random-oracle assumptions,
verifier cost, and implementation receive independent cryptographic review.

### Research update (8 December 2026): linked spend-witness slice

A second isolated Binius64 circuit now links a private spend secret to a
committed note, derives a deterministic nullifier from the note key material,
and proves the note commitment lies under a public SHA-256 Merkle root. The
test tree is only four levels deep. Its valid proof measured setup 0.86 s,
proving 1.07 s, verification 1.70 s, and 370,640 bytes on the same Windows x64
development host. Mutating the secret or a Merkle sibling was rejected by the
circuit constraints. Reproduction commands and limitations are recorded in
`tools/pq-shielded-prototype/README.md`.

This earlier circuit was not composed with the balance circuit. It did not
prove global nullifier uniqueness (which is a consensus state transition),
recipient or transaction-digest binding, encrypted note recovery, chain reorg
behavior, or a production-depth tree. The current Monario private pool still uses the
Orchard/Ironwood proof system; the separate ML-DSA testnet profile is
transparent-only and does not make those existing private spends
post-quantum-resistant.

The public Zcash PQ design book describes related preimage-based authorization,
nullifier derivation, note-opening and lineage approaches, but says no design
has been adopted and identifies unresolved design questions. Its own Zoodles
chapter explicitly marks key-chain and lineage details open. Therefore these
small circuit timings are not comparable to its modeled full transactions and
do not establish that Monario can meet user-facing latency. A toy unified
statement has now been measured below. The next engineering step is to bind a
reviewed statement to Monario's actual address and ledger formats, including
recipient recovery, expiry and profile; then test stateful duplicate-nullifier
and reorg behavior before evaluating a consensus upgrade.

### Research update (8 December 2026): unified one-input transaction relation

The `spend-membership` experiment now composes those statements in one
depth-32 SHA-256 tree circuit: a hidden input note opens to a spend secret and
amount; its deterministic nullifier is public; the note commitment is a member
of the public root; two new notes open to hidden output amounts; and the input
amount equals both output amounts plus a public fee, with overflow rejected.
The output commitments, nullifier, root, and fee form the 33 public words. With
the pinned Binius64 revision on the same Windows x64 development host, this run
reported setup 0.97 s, proving 1.21 s, verification 1.97 s, a 385,776-byte
proof, and 27,323 AND constraints. Invalid balance, wrong-secret, and
membership-path mutations were rejected before proving by the balance,
nullifier, and membership-root constraints respectively.

The depth is 32, but the tree hash and note encoding are experimental and do
not match Monario's existing Orchard/Ironwood commitment tree. The relation
does not enforce global nullifier uniqueness in ledger state, bind transaction
expiry/profile or a recipient address, encrypt outputs for receiver recovery,
or test reorg/restore semantics. It uses an unreviewed Binius64 revision and
configuration, and its local timings do not establish security or production
performance. An isolated `note_encryption.rs` experiment now encrypts a fixed
experimental note opening with the `hpke` 0.15.1 crate's ML-KEM-768, SHAKE128,
and ChaCha20-Poly1305 suite. It authenticates a profile id, output index, and
note commitment as associated data; decryption recomputes and checks the note
commitment. The spend-membership demo exercises both output openings through
that recovery path. The crate's PQ KEM identifiers follow an IETF draft and its
README says the crate has not received a paid audit. This ciphertext is not
bound to the Binius proof or a Monario address, and is not used by the wallet or
consensus.

### Research update (9 December 2026): chain-profile binding

The isolated circuit now takes the 32-byte chain validation profile as a
public proof input and includes it in the note-commitment and nullifier
preimages. The note-encryption experiment includes that same profile in its
commitment and associated data, so a note opening recovered under a different
profile fails its commitment check. A verifier mutation test changes the
profile public input after proof generation and requires verification to fail;
the equivalent nullifier mutation is also rejected. A Windows x64 run with the
pinned Binius64 revision measured setup 0.95 s, proving 1.28 s, verification
1.82 s, a 385,776-byte proof, 41 public words, and 27,334 AND constraints.

This only demonstrates statement-level chain separation in the toy circuit.
The profile is not yet connected to a Monario manifest or consensus verifier;
recipient/ciphertext binding, transaction expiry, global nullifier uniqueness,
ledger rollback/reorg handling, production address and tree compatibility,
cryptographic review, and wallet integration remain unresolved. CI now runs the
profile-mutation rejection case. This change does not activate or upgrade any
testnet or mainnet consensus.

### Research update (11 December 2026): receiver-owned spend authorization

The isolated spend-membership experiment now binds each output commitment to a
receiver-provided spend-key commitment. The receiver generates an independent
32-byte spend preimage with the OS CSPRNG; the sender sees only its domain
separated SHA-256 commitment and the ML-KEM encryption public key. The spend
preimage is no longer sender-selected or included in the encrypted note. The
input circuit proves knowledge of the preimage matching its committed
spend-key value and uses that value in nullifier derivation. The prototype
address therefore adds the receiver's 32-byte spend-key commitment (encoded
length 1,681 characters). The valid spend witness is populated from a
receiver-generated preimage; the negative case mutates it and is rejected. The
secret is held in a zeroizing wrapper.

The updated Windows x64 run measured setup 1.10 s, proving 1.31 s, verification
1.92 s, a 385,776-byte proof, 41 public words, and 26,606 AND constraints.
Unit tests cover receiver-secret commitment derivation, address round-trip,
recipient and sender note recovery, and commitment-mismatch rejection; invalid
spend secret, membership, balance, and mutated public nullifier/profile cases
were rejected.

The note experiment now provides separate ML-KEM receiver and sender outgoing-
view ciphertexts, both authenticated against the same chain profile, output
index, and note commitment. A single output-construction function uses the same
opening for both. Recipient and sender recovery each recompute the commitment
and reject mismatched plaintext. This follows the established pattern in the
[Zcash protocol specification's recipient decryption](https://zips.z.cash/protocol/protocol.pdf#page=67)
and [outgoing recovery](https://zips.z.cash/protocol/protocol.pdf#page=68):
wallets validate recovered note plaintext against the public commitment rather
than asking consensus to decrypt private outputs.

The transaction proof still does not prove that either ML-KEM ciphertext
encrypts the exact note opening. The wallet must construct both ciphertexts
from the same note, and every recovery path must reject commitment mismatches.
The prototype is not connected to durable wallet key derivation/storage,
scanning, consensus nullifier state, or the production Orchard/Ironwood tree
and note format. It does not change testnet consensus and must not be used for
funds.

Each encrypted output now has a strict version-1, 2,353-byte encoding with a
32-byte note commitment, two 1,088-byte ML-KEM-768 encapsulations, a 56-byte
recipient ciphertext, and an 88-byte outgoing-view ciphertext. Its decoder
rejects wrong versions, truncation, trailing data, and invalid fixed-width
framing. The circuit experiment adds a public, domain-separated digest of the
canonical two-output bundle. The proof now binds to these exact bytes; a test
mutates a recipient ciphertext, recomputes the digest, and confirms the original
proof is rejected. This closes post-proof byte
substitution only. It does not prove that a sender-created ciphertext decrypts
to the note opening used by the proof; HPKE encryption correctness remains
outside the circuit and receiver-side commitment validation remains necessary.
The verifier simulation now decodes output records and sources output
commitments from those records. A separate mutation changes a decoded
commitment and its public input and bundle digest together; the existing proof
is rejected. CI runs both output-mutation cases.
The updated local run measured setup 1.05 s, proving 1.33 s, verification
1.94 s, a 385,776-byte proof, 49 public words, and 26,606 AND constraints.
CI now runs this ciphertext-mutation rejection case. No node, wallet scanner,
transaction format, or consensus code consumes this statement.

The isolated `pq_address.rs` prototype carries the full 1,184-byte ML-KEM-768
public key, 32-byte spend-key commitment, and 32-byte profile in a versioned
Base64URL address with a domain-separated 8-byte checksum. Its current
encoding is 1,681 characters; tests check key encoding, commitment, canonical
round-trip, network/profile separation, and checksum mutation. The existing
90-character address limit cannot carry a full PQ receiver key. This format is
not integrated, has no QR presentation or wallet derivation/recovery path, and
is not a selected consensus address. The next step is a reviewed address and
note protocol, including ciphertext-proof binding, wallet scanning/recovery,
authenticated ledger state transitions, and
cross-implementation vectors.

An isolated PQ-primitives experiment lives in `tools/pq-prototype/`. The node
crate also has a non-default `pq-testnet` feature that stores an independently
generated ML-DSA-65 peer identity inside the existing encrypted identity
envelope. It supports upgrading a legacy identity store and preserves the PQ
key through configuration changes and password rotation. With explicit
`--pq-config`, an opt-in PQ-only TLS transport path wraps the existing
application P2P protocol and rejects fallback to Noise. This transport remains
optional; the default V6 path still uses Noise.

A separate manifest value, `pq-testnet-transparent-v2`, selects an experimental
testnet consensus verifier for transparent transaction authorization and
coinbase encoding. Its address profile tags, output-key commitments, and
transaction-effects digests use full 48-byte SHA-384 outputs. The node CLI routes `run` and solo `mine` through that
verifier. The PQ test suite covers local mining, transaction validation,
separate-process sync, and PQ-only peer transport. The executable CLI now also
has a separate-process integration test that runs one node and one miner with a
PQ consensus manifest and pinned PQ transport, verifies that both report the
same mined height-one tip, and checks clean shutdown. PQ transport configuration
is bound to the explicitly selected nonzero manifest profile rather than a
single unrelated hard-coded profile; wrong profile pins still fail closed.
This is a prototype profile, not a chain-wide PQ upgrade: shielded transaction
proofs remain curve-based, and block/transaction identifiers, profile hashes,
and proof of work retain 32-byte or classical constructions. It must not be
used for funds or mainnet. The PQ runtime rejects the classical scan
endpoint and off-host RPC listener. The default V6 profile and binary remain
unchanged. The tools prototype remains isolated from production code. It tests
all three FIPS 204 parameter sets' key/signature sizes and signature round
trips, plus ML-DSA-65 rejection of changed messages, wrong keys, and a mutated
signature. It also tests ML-KEM-768 shared-secret agreement, encoded key and
ciphertext sizes, and implicit rejection after ciphertext mutation. It is
intentionally excluded from the production workspace and consensus. Its pinned
rustls/AWS-LC TLS 1.3 test also completes an X25519MLKEM768 handshake and
verifies the negotiated hybrid group at both ends. Both peers send ML-DSA-65
identity proofs through the encrypted channel; signatures bind the TLS
exporter, both pinned test keys, the test network profile, and each peer's
client/server role. The test rejects a modified profile, an incorrect identity
pin, and a classical-only client connecting to a hybrid-only server. The
callable blocking TCP transport API in `tools/pq-prototype/src/transport.rs`
also has loopback tests of its versioned peer-ID/key exchange, mutual
exporter-bound ML-DSA proofs, profile/pin rejection, and application-stream
gating. This remains an isolated thread-level transport experiment with
generated keys and certificates, separate from the PQ node runtime and not a
migration of Monario's Noise wire protocol. Both
RustCrypto `ml-dsa` 0.1.3 and `ml-kem` 0.3.4 document that they have not been
independently audited. The FIPS 205 `fips205` 0.5.0 crate was added strictly as
a comparative experiment; its documentation describes source-level constant-
time analysis and known-answer testing, which is not an independent audit or
cryptographic approval. On this Windows 11 x64 host (Intel Core i9-14900K, Rust
1.96.0), the latest release run reported:

| Algorithm | Public key | Signature | Keygen | Median hedged sign | Median verify |
|---|---:|---:|---:|---:|---:|
| ML-DSA-44 | 1,312 B | 2,420 B | 665 μs | 1,090 μs | 175 μs |
| ML-DSA-65 | 1,952 B | 3,309 B | 806 μs | 1,563 μs | 262 μs |
| ML-DSA-87 | 2,592 B | 4,627 B | 1,173 μs | 1,703 μs | 421 μs |
| SLH-DSA-SHAKE-128s (FIPS 205) | 32 B | 7,856 B | 630,318 μs | 3,628,137 μs | 3,553 μs |
| Monario secp256k1 ECDSA local baseline | 33 B compressed | 70 B DER | — | 155 μs | 131 μs |

ML-KEM-768: 1,184-byte encapsulation key, 1,088-byte ciphertext, 201 μs
key generation, 154 μs median encapsulation, and 202 μs median decapsulation.

ML-DSA and ECDSA timing medians use 101 iterations; SLH-DSA medians use 11
iterations; key generation is one sample. ML-KEM uses 101 encapsulation /
decapsulation iterations. In this run ML-DSA-65 signing was about 10x the
ECDSA baseline, while SLH-DSA-SHAKE-128s signing was about 23,000x slower and
had a 7,856-byte signature. That is too slow for the prototype's routine wallet
send target; it remains an assumption-diverse candidate for separately designed
recovery or migration flows, not a selected spend algorithm. Timings are local
microbenchmarks and vary between runs; they do not imply equivalent security
levels or predict transaction, wallet, or node throughput.

For node transport, the standards path has advanced: RFC 10024 specifies
X25519MLKEM768 (and two other PQ/T combinations) for TLS 1.3, using the hybrid
key-exchange framework in RFC 9954. This is a strong candidate to evaluate
against Monario's current custom Noise XX transport. It is not wire-compatible
with Noise and cannot be swapped into the existing protocol without changing
the handshake, identity authentication, transcript binding, downgrade rules,
framing, and interoperability profile. ML-KEM itself does not authenticate
peer identity. The TLS test's ML-DSA proof demonstrates a possible separately
pinned authentication layer for the prototype only; it does not define a
production node identity or pin-management scheme.
Run it with:

```sh
cargo test --locked --manifest-path tools/pq-prototype/Cargo.toml
cargo test --release --locked --manifest-path tools/pq-prototype/Cargo.toml -- --ignored
cargo run --release --locked --manifest-path tools/pq-prototype/Cargo.toml
```

The lockfile pins the prototype dependencies; use `--locked` for repeatable
test runs. The TLS tests use a generated local test certificate and pin
X25519MLKEM768 as the only key-exchange group on both endpoints. The transport
API's ML-DSA identity proof uses temporary generated test keys; no production
identity format or pin-management scheme has been selected. It does not validate
production certificate issuance, persistent peer keys, cross-process
interoperability, Monario connection framing, or a Noise-compatible migration.

The benchmark reports local ML-DSA key-generation time and median hedged signing
and verification time over 101 iterations, alongside a fixed-key ECDSA local
baseline; it also reports ML-KEM-768 key generation and median encapsulation /
decapsulation time. Its benchmark does not measure hybrid handshake or peer
authentication costs, transaction verification, block growth, wallet
derivation/backup, or constant-time and side-channel properties. Record
hardware, OS, compiler, and exact crate lockfile when using results for
comparisons.

The transparent-spend experiment also has a bounded canonical transaction
envelope and domain-separated identifier. It resolves every input against a
caller-provided trusted UTXO lookup, checks each ML-DSA authorization against
the locked output's public-key commitment, rejects duplicate or missing
outpoints and expired transactions, and enforces input value = outputs + fee
with checked arithmetic. Tests cover canonical encode/decode, identifier
stability, malformed framing, and those spend checks. The profile-bound PQ
Bech32m receiver codec is now in `crates/address`, and
`monario-wallet` exposes matching deterministic ML-DSA-65 derivation only under
its opt-in `pq-testnet` feature; that method rejects mainnet. The verifier now
lives in `crates/pq-consensus`, shared by the isolated prototype and the
node's non-default `pq-testnet` build. A node regression test constructs work,
mines a low-difficulty RandomX block paying its experimental PQ coinbase lock,
and submits it through the node's generic mining path. The prototype also
submits a mined block to two independent persistent chain databases. The node
solo mining operator now accepts verifier-specific coinbase construction; a
PQ-feature test confirms it builds an ML-DSA-locked work packet under the PQ
verifier. The opt-in `pq-testnet` node CLI selects this verifier for `run` and
solo `mine` when the chain manifest names `pq-testnet-transparent-v2`; the
default V6 profile remains unchanged. The node also has a two-node integration
test using separate OS processes, independent node drivers and persistent chain
databases, loopback TCP, generated PQ identities, and pinned PQ-only transport.
One process mines a PQ coinbase block; the other validates and persists it,
submits a signed payment, and confirms the payment in the next block. This does
not launch the end-user node CLI, persist encrypted node identities across
restarts, or qualify a public network deployment. The wallet scanner
now supports these transparent PQ coinbase/spend encodings only under the same
opt-in feature. It can incrementally scan and build a locally verified payment
from mature outputs, including an internal change output. Input claims are
committed to the encrypted wallet before signing, and the exact signed bytes
and transaction ID are committed before the payment is returned. Change
indices are durably issued, and subsequent sends exclude claimed inputs. A node
regression exercises reservation persistence across wallet reopen, signed
send, node admission, mining, and resulting balance. The scan projection
remains in-memory and this path is not integrated with the desktop wallet; it
is not suitable for user funds. Shielded scanning/proofs are still absent.
These wire formats and derivation rules remain experimental and are not a final
production consensus choice.

The node's PQ TLS module separately has a real OS-process test: a child test
process creates its own ML-DSA peer identity and TLS listener, while the parent
creates an independent client identity, authenticates using the published
peer/certificate pins, verifies the X25519MLKEM768 group, and exchanges an
application message. This covers cross-process transport framing and
authentication only; it does not start two full node CLI processes, persist
their encrypted identities, or validate process-level chain synchronization.

Verification on 8 December 2026: the isolated prototype suite passed (16/16
regular tests; one release-only test remains ignored). Its release-only
SLH-DSA-SHAKE-128s test also passed, including
tampered-message, context, and signature rejection. The regular suite includes
transparent UTXO lookup/value-conservation checks, actual loopback TCP use of
the transport API, X25519MLKEM768-only
negotiation, peer-key pin checks, profile mismatch rejection, and no classical
fallback. `cargo fmt --manifest-path tools/pq-prototype/Cargo.toml -- --check`
also passed. These are development checks, not a release or activation gate.
The full `cargo test --workspace --locked` run passed the 297 node tests and
the completed chain, transaction, wallet-storage, address, PoW, CLI, and launch
groups, but the wallet-CLI library group finished 100 passed / 6 failed. One
transaction-construction failure was rerun alone and reproduced
(`full_cli_constructs_and_validates_after_production_coinbase_maturity`,
`Transaction` at `crates/wallet-cli/src/transaction_tests.rs:644`), with the
underlying `ImmatureCoinbase` reason confirmed during diagnosis: that fixture
mines 100 blocks while production maturity is 240. The two operator fixture
failures similarly start from 133 blocks despite using production maturity. Two
scan assertions still expect the prior cache/address-window behavior (the current
code explicitly rebuilds a corrupt cache and expands scanning to all issued
addresses). The remaining failure is the Windows held-database-owner test, where
the concurrent scan unexpectedly succeeds; its locking expectation needs a
separate cross-platform investigation. These pre-existing test/fixture issues
were not folded into the PQ prototype changes. Therefore the full workspace is
not green and these results are not a release gate.

### Research conclusion (5 December 2026)

There is no reviewed, production-ready drop-in private pool that can safely
replace Ironwood in this codebase today. NIST-standardized primitives address
signatures and key establishment, but they do not provide the full private
transaction proof, commitment, nullifier, and balance-conservation protocol.
The current public Zcash PQ work compares candidate hash-based and lattice-based
systems; it explicitly includes experimental designs and open security analyses.
One current study notes outstanding zero-knowledge proof obligations for its
Ragu-based lattice path. Therefore this project must not select that candidate
or another research prototype solely from benchmark charts.

For transparent authorization, ML-DSA is the practical first prototype because
it is a NIST-standardized general-purpose signature. SLH-DSA is a valuable
hash-based alternative to benchmark, especially for independent-assumption
diversity, but its signature and signing costs must be measured for transaction
and block limits. Neither algorithm is hereby adopted as a consensus rule.
For encrypted peer sessions, ML-KEM is the relevant standardized primitive, but
the FIPS 203 page currently carries an errata notice and a KEM does not
authenticate peers. Any transport design must address authentication and
downgrade resistance separately.

#### Research update (11 December 2026): ZKPoSP for legacy HD addresses

The newly published ZKPoSP paper proposes proof-based signing for BIP32-secp256k1,
BIP32-Ed25519, and SLIP-10/Ed25519 while preserving the existing public keys.
It separates a reusable derivation certificate from a message-specific signing
proof. This could be relevant to a future transparent-wallet migration because
Monario's transparent wallet uses BIP32-secp256k1, but it does not make the
existing ECDSA consensus rule safe: every verifier would need a new canonical
proof format and validation rule, and the wallet's exact derivation paths,
exported extended public keys, address commitments, and legacy-fund policy must
be audited against the paper's conditions.

The paper reports, for its Binius64 implementation, roughly 0.23 seconds to
prove and 0.20 seconds to verify a derivation certificate (about 0.4 MB), then
about 70 ms to prove and 80 ms to verify a signing proof (about 0.28 MB). These
are the authors' measurements, not Monario benchmarks. More importantly, the
paper estimates about 100 bits of classical soundness but roughly 64 bits for
the query phase against quantum provers under its stated analysis. It also
identifies true-simulation extractability in the quantum random-oracle model
as an assumption not established for the concrete Binius64 instantiation, and
states that the work is covered by pending patent applications with no license
implied. Those are blocking production questions for a consensus-critical
signature system.

Treat ZKPoSP as a research candidate for address-preserving migration, not as a
replacement for the current ML-DSA testnet profile or a chain activation. Do not
adopt it until a license is resolved, the proof security target is raised and
independently reviewed, Monario path/export compatibility is verified, and
consensus-level malleability, replay, encoding, resource-limit, and migration
tests are specified. Direct ML-DSA changes addresses and requires migration,
but has a standardized signature construction and much smaller signatures;
ZKPoSP trades that migration for significantly larger proof objects and a new
proof-system assumption.

Source: [ZKPoSP, IACR ePrint 2026/1508 (7 December 2026)](https://opencryptology.org/2026/1508/text).

Accordingly, the safe implementation sequence is: first specify and prototype
the transparent PQ output and wallet key format behind a new isolated testnet
profile; in parallel define the private pool from a reviewed hash-based or
lattice-based proof/commitment stack; then migrate node transports and other
operator keys; finally integrate all selected components under one new
consensus profile and run multi-client testnet audits before any launch. Do not
advertise the existing chain as post-quantum secure during this transition.

### 1. Define a new, versioned protocol before implementation

Create a public protocol specification for a new consensus version and address
namespace. Specify canonical encodings, domain separation, limits, signing
preimages, transaction IDs, fee accounting, tree construction, nullifiers,
proof verification, wallet backup/derivation, and rejection behavior. Keep old
and new network identities distinct until a reviewed activation is coordinated.

#### Experimental transparent-spend authorization vector (8 December 2026)

`tools/pq-prototype/src/lib.rs` now defines a non-consensus ML-DSA-65 v2
authorization envelope for a transparent spend. Its domain-separated preimage
binds the testnet profile, previous outpoint, and a domain-separated digest of
canonical transaction effects. The effects
encoding is versioned and bounded to 256 ordered outputs and includes each
receiver-key commitment, value, fee, and expiry height. Verification also
checks that the included ML-DSA-65 key hashes to the authorization-key
commitment supplied by the spent output; address and key commitments use full
SHA-384 digests with v2 protocol domains. The strict fixed-width
authorization encoding is 5,386 bytes (1,952-byte
public key, 3,309-byte signature, and 125-byte header). Tests cover round-trip
encoding and verification of canonical effects, changed profile/outpoint/
output/fee/expiry, wrong
key commitment, wrong version, trailing data, and zero
profile/outpoint/effects/expiry rejection.

This is a deliberately naive per-input envelope that repeats the public key.
The prototype now wraps it in a bounded canonical spend transaction and checks
input UTXO locks, duplicate or missing inputs, checked value conservation, and
expiry against the next chain height. Its experimental `TestnetVerifier`
implements Monario's `TransactionVerifier` contract: it accepts only this
envelope, reads spent values and lock commitments through the real `LedgerView`,
returns chain-authenticated effects, and binds the transaction and authorization
digest into a profile-scoped block commitment. A test invokes this adapter using
the chain crate's `TransactionContext` and a `LedgerView` fixture.

The prototype now also frames an experimental fixed-width PQ coinbase record,
binds its identity to the profile, and returns a height-bound ML-DSA key
commitment as the mining output lock. The existing chain body validator remains
responsible for enforcing coinbase placement and the maximum reward. The test
builds a coinbase-only chain template through the real chain engine and confirms
that an overclaimed payout is rejected. Other checks cover height, key-lock
output, malformed framing, and invalid commitments.
The node's `pq-testnet` build now accepts an explicit
`pq-testnet-transparent-v2` manifest consensus and `chain-init` creates a
height-zero database with the matching profile-bound verifier. The default
build rejects that manifest, and the generic `check`, `run`, and `mine` paths
fail closed for it. A node integration test mines a PQ coinbase, admits and
mines an ML-DSA-authenticated transparent spend, and checks the resulting UTXO
transition. Opt-in node peer sync and wallet scanner/build/sign coverage now
exist as described in the prototype results above, but this does not complete
desktop-wallet integration, shielded proofs, or network activation.
It is not a complete full-block PQ verifier, a consensus rule, or a migration
transaction. A production format must specify those semantics and budget for
multi-input signatures while preserving strict canonical parsing and domain
separation.

On the Windows 11 x64 host noted above, the release benchmark measured 1,055 μs
one-sample key generation, 2,204 μs median authorization signing, and 503 μs
median decoding plus verification across 101 operations. These values describe
the complete toy envelope and are not directly comparable with the primitive
only measurements above. The isolated suite now passes 15 tests (one release-
only test is ignored by default), including chain-verifier spend and coinbase
adapter checks. None of this activates or changes consensus.

### 2. Transparent funds

Prototype a new transparent output type with post-quantum spend authorization.
Evaluate NIST ML-DSA and SLH-DSA for verification cost, signature/public-key
size, script and block growth, hardware-wallet feasibility, deterministic backup
and derivation, and implementation maturity. Do not assume either scheme drops
into a current 5 MB block / 2 MB transaction profile unchanged. Define a
wallet-supported, explicit migration transaction from legacy secp256k1 outputs
to the new output type while the old keys are still safe.

The migration specification must decide what happens to old funds not migrated
by a cutoff. Freezing, recovery, or continued legacy spending is a social and
consensus decision with serious ownership implications; do not silently choose
one in code.

### 3. Private funds

#### Opt-in shielded v5 integration (30 December 2026)

The wallet now has an opt-in `pq-shielded-testnet` feature that derives a
deterministic ML-KEM-768 receiver key from the existing wallet seed, profile,
network, account, scope, and address index, plus an account-level outgoing-view
key. The feature rejects mainnet. It can construct paired recipient and
sender-view ciphertexts from one fresh note opening, then recover either side
while authenticating profile/index/commitment as associated data and checking
the plaintext against its commitment. ML-KEM private keys and note-secret
buffers use zeroizing storage. Tests cover stable/scoped derivation,
testnet-only behavior, both recovery paths for one output, wrong
account/index/profile/key, and commitment mismatch.

The `pq-shielded-testnet` feature now connects the long-form testnet receiver
format to wallet scanning, a shared pool state in node validation, shielded
deposit/spend/withdrawal transactions, CLI operations, and GUI payment handlers.
The separate `pq-testnet-shielded-v5` manifest selection is opt-in and has no
committed public genesis. The transparent v2 profile and default V6 remain
separate. A two-process node test uses independent SQLite stores and pinned PQ
transport to mine a deposit, recover notes, make private spends, withdraw to a
transparent output, reopen both chains, and test the detached spend on a fork.
Its latest isolated Windows x64 rerun passed in 277.67 seconds with the prover
hash pinned into the node build.
CI now includes this test in its native platform matrix. The GUI payment test
drives payment handlers using disposable wallets and a local node. Its latest
Windows x64 rerun passed in 477.31 seconds, including mined receipts,
shielding, transparent and private sends, and a two-note withdrawal. It does
not drive interactive desktop clicks. These are testnet integration results,
not a production launch qualification.

The same ignored two-process node integration test passed under WSL2 Ubuntu
with the locked Linux build in 324.45 seconds. This adds Linux execution
evidence for the persisted deposit, private spend, transparent withdrawal,
reopen, and fork/recovery path. It is a local WSL2 run, not a native Linux
release qualification or a macOS result.

Important limits remain. The pool uses a depth-32 SHA-256 tree and one rolling
UTXO. The proof relation is pinned to an unreviewed Binius64 revision. It does
not prove that ML-KEM ciphertexts decrypt to the committed output openings;
receivers check this after decryption. The HPKE suite uses draft identifiers
and an unaudited crate. The local multi-node path is slow, with this Windows
scenario taking about 4.7 minutes. Private spends are parent-bound without a
height expiry, and wallet recovery/reorg behavior has only test coverage, not
an independent security review. This profile must remain isolated testnet
research and must not hold real funds.

An adversarial Windows rerun confirmed the ciphertext gap: changing a
recipient ciphertext before constructing the proof still produces a proof
that verifies, while the recipient cannot decrypt the output. The Linux
integration pass above does not cover or close this counterexample. This is a
consensus-blocking correctness issue for private output creation and must be
fixed with a relation that constrains recipient-key encryption and output
opening together, then tested with adversarial ciphertext substitutions.

A separate RISC Zero feasibility probe on 1 January 2027 used an isolated
guest to recompute the current 40-byte note commitment and recipient HPKE
encryption, including ML-KEM-768, SHAKE128, and ChaCha20-Poly1305. The ML-KEM
dependency was pinned to the wallet's `0.3.5` version. Under WSL2 Ubuntu, the
default local prover had not returned a receipt after approximately 4 minutes
50 seconds, while its `r0vm` worker used roughly 9 GiB resident memory. The
experiment was stopped, so this is not a completed-proof benchmark or security
result. It is evidence that this generic VM route is not a usable immediate
wallet candidate on this host. The isolated experiment did not change Monario
code or consensus. A completed, optimized full-relation proof and adversarial
verification remain required before considering any backend.

Additional process-boundary checks passed on 22 October 2026. The Windows
AppContainer test proved that the proof worker cannot read a host manifest or
connect to a local TCP service. The Linux restricted-child test passed its
file-read and TCP/UDP denial assertions. Separately, two executable Monario
nodes passed the Windows CLI integration test for a mined block, convergence
to the same tip, and one connected peer using the PQ-only pinned transport
(26.12 seconds). This covers the opt-in transparent testnet profile; it does
not activate PQ rules in the default chain or prove the shielded ciphertext
relation above.

The complete Windows `monario-node` suite with `pq-shielded-testnet` enabled
passed 325 library tests, 5 CLI tests, and 4 launch tests. Three library tests
were ignored, including the long shielded library integration test run
separately above. The library suite took 797.62 seconds. The previously ignored
executable shielded-v5 CLI test also passed after building the prover, compiling
the node with its SHA-256 pin, and placing the pinned prover beside the node.
Two actual node processes started the isolated
profile, connected over pinned PQ transport, mined, and converged in 35.14
seconds. This test covers node startup and chain sync; it does not exercise a
shielded payment through the executable CLI or close the ciphertext-proof gap.

Keep the Ironwood v3 note recoverability property as a migration input. The
current experimental pool is not an approved migration design. Define a
reviewed migration for existing notes and evaluate whether the current hash
commitment/nullifier tree, encryption suite and proof relation meet explicit
post-quantum security targets. A PQ signature alone is insufficient if the
proof system or commitment tree remains curve-based.

Compare candidate hash-based and lattice-based proof/commitment systems on
security reductions, circuit expressiveness, proof size, verifier cost, prover
memory/time, recursion, batching, wallet scanning, and privacy leakage. Define
how existing Ironwood notes migrate or recover without creating value or
allowing forged notes. This is a research and protocol-design gate, not a
library-selection task.

### 4. Nodes, operators, and communications

Version Noise/P2P, remote scan, mining-pool, service-control and finality-pin
formats. For new transport sessions, evaluate a hybrid classical plus ML-KEM
handshake during a transition, with transcript binding, authenticated peer
identity, downgrade prevention, bounded parsing, and key rotation. Define a
separate PQ authentication strategy; ML-KEM alone does not authenticate a peer.
Replace curve-based service/operator authorization where it affects consensus.
Do not let legacy and new protocols silently negotiate down.

For the current node transport, prototype standards-based X25519MLKEM768 TLS 1.3
before considering a custom Noise hybrid. Test two independently configured
nodes with exact hybrid suite pinning, authenticated peer identities, transcript
binding, altered/replayed handshake messages, wrong network/profile identities,
and forced classical-only negotiation. A PQ KEM handshake by itself is not
authenticated and must not silently authorize a peer. If custom Noise is kept,
the hybrid Noise construction and its security argument require separate
expert review; do not concatenate two shared secrets ad hoc.
The current transport-only testnet-v2 profile proposal is documented in
[`pq-testnet-v2-transport-proposal.md`](pq-testnet-v2-transport-proposal.md).

### 5. Hashes, wallet derivation, and proof of work

For a future chain-wide PQ profile, use NIST post-quantum security Category 4's
collision-search benchmark (collision search on a 384-bit hash) as the minimum
design target for consensus-critical hash domains. SHA-384 and SHA3-384 are
candidate 48-byte outputs, not a selected wire format; the profile must retain
the full output and version every encoding rather than truncating it to the
current 32-byte `Hash`. NIST categories are resource-comparison benchmarks, not
a claim of a fixed number of quantum queries or a guarantee against future
cryptanalysis. The PQ transparent testnet v2 profile uses 48-byte digests for
address profile tags, receiver commitments, and transaction effects, but still
uses 32-byte block and transaction identifiers and a 32-byte consensus profile.
It does not meet the chain-wide target. Recompute block, transaction, address,
commitment-tree, nullifier, and profile encodings together in a separate
consensus version, and measure storage, bandwidth, sync, and miner costs before
activation. Define new seed-to-key derivation for PQ keys and a recoverable
backup format; never reinterpret existing secp256k1 scalars as PQ secret keys.
Model quantum search against RandomX and the difficulty adjustment separately;
this hash target does not make proof of work quantum-resistant.

NIST IR 8547 defines Category 4 using collision search on a 384-bit hash
function. The generic BHT collision algorithm motivates treating digest length
as a separate design constraint; its query complexity alone is not a practical
resource estimate. See [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)
and [NIST's PQC security categories](https://csrc.nist.gov/projects/post-quantum-cryptography/evaluation-criteria/security-%28evaluation-criteria%29).

#### Current mining assessment (8 December 2026)

Monario currently verifies RandomX v2.0.1 with a 256-bit digest and adjusts its
target with branch-bound ASERT. RandomX was designed to reduce specialized
hardware advantages through CPU-oriented, memory-hard execution; that design
goal is not a proof of quantum resistance. Grover search gives a quadratic
query-complexity improvement for unstructured preimage search, but translating
that bound into a practical mining advantage requires a reversible RandomX
oracle, coherent memory access, error-correction and circuit-cost estimates,
plus the chain's finite block-race window. Classical RandomX memory use alone
does not settle those costs.

No proof-of-work change is selected here. Swapping RandomX for an unreviewed
"quantum-resistant" hash or puzzle would change consensus and could weaken
availability, decentralization, or reorganization resistance without removing
the generic search attack. Any candidate must be specified as a separate
testnet consensus profile and evaluated against both classical and quantum
resource models before miners activate it. The current PQ transparent-spend
profile therefore remains experimental and does not claim quantum-safe mining.

The next PoW gate is a published, reproducible resource model for the exact
RandomX version and Monario target schedule, including coherent-memory
assumptions and attacker block-production probability. Compare any alternative
only after fixing the security target and miner hardware model; change consensus
only with a new profile, genesis, and independently reviewed test vectors.

## Required rollout gates

1. Publish the threat model, draft spec, cryptographic assumptions, data-size
   estimates, and migration policy for community review.
2. Select algorithms only after review of standards, mature implementations,
   constant-time behavior, side-channel exposure, licensing, and independent
   cryptanalysis. Record exact versions and errata status.
3. Build isolated prototypes and cross-implementation test vectors. Benchmark
   node validation, wallet signing/scanning, network bandwidth, block capacity,
   and memory under adversarial inputs.
4. Add a new consensus version and address types behind a new testnet profile.
   Exercise reorgs, malformed/oversized signatures and proofs, migration,
   recovery, wallet restore, and mixed-version rejection.
5. Obtain independent protocol and implementation audits; publish findings and
   remediation. Coordinate node, wallet, miner, explorer, exchange, and release
   readiness before any mainnet activation height is chosen.
6. Ship an explicit user migration path with clear balance accounting and
   backups. Monitor activation and retain documented historical validation.

## Minimum isolated testnet-v2 matrix

1. **Identity separation:** old testnet root/profile and new PQ testnet root/profile
   are distinct; nodes, wallets, signed transactions, checkpoints, and receipts
   reject cross-profile replay.
2. **Transparent authorization:** publish test vectors for canonical PQ output
   bytes, signing preimages, ML-DSA keys/signatures, malformed encodings, wrong
   keys, altered messages, expiry, and fee accounting. Measure maximum serialized
   block/input sizes and full node verification, not only signature speed.
3. **Migration:** move legacy outputs only through explicit, value-conserving
   transactions. Test duplicate spends, reorgs, partial migration, restore from
   old backups, and keys whose public key is already exposed.
4. **Shielded pool:** independently implement and cross-check proofs, notes,
   commitments, nullifiers, encryption, balance conservation, and wallet scan
   vectors. Reject malformed and oversized proofs before expensive verification.
5. **Network:** use the selected standards-based hybrid handshake and a separately
   reviewed identity-authentication design. Test cross-implementation handshake
   vectors, replay, transcript mutation, downgrade attempts, wrong profile pins,
   reconnects, rekeys, and authenticated traffic after negotiation.
6. **Consensus operation:** run two or more test nodes through sync, transaction
   relay, mining, restart, reorg, old/new version combinations, and adversarial
   resource limits. No activation claims until the full workspace and protocol
   suites pass and independent reviewers sign off.

## Security claims

Use “post-quantum resistant under [named assumptions and security level]” rather
than “quantum-proof.” No design can promise security against every future
quantum algorithm, implementation bug, side channel, or cryptanalytic advance.
The migration must preserve the existing priorities: consensus safety, no
unauthorized issuance, user control of funds, privacy, and availability.

## References

- [NIST FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST SP 800-227: Recommendations for Key-Encapsulation Mechanisms](https://csrc.nist.gov/pubs/sp/800/227/final)
- [RustCrypto ML-KEM 0.3.4 security notice](https://docs.rs/ml-kem/0.3.4/ml_kem/)
- [RFC 10024: PQ/T hybrid key agreement for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024.html)
- [RFC 9954: Hybrid Key Exchange in TLS 1.3](https://www.rfc-editor.org/rfc/rfc9954.html)
- [NIST FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205: SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [NIST IR 8547: Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)
- [FIPS 205 Rust implementation `fips205` 0.5.0](https://docs.rs/fips205/0.5.0/fips205/)
- [NIST SP 800-227: Recommendations for Key-Encapsulation Mechanisms](https://csrc.nist.gov/pubs/sp/800/227/final)
- [Post-Quantum Zcash design work](https://zcash.github.io/pqzcash/index.html)
- [Ironwood quantum recoverability](https://zcash.github.io/ironwood/concepts/quantum-recoverability.html)
- [Post-Quantum Zcash proof systems](https://zcash.github.io/pqzcash/proof-systems.html)
- [Post-Quantum Zcash PCS frontier](https://zcash.github.io/pqzcash/proof-systems/pcs-frontier.html)
- [Post-Quantum Zcash: What Kishu Is Made Of](https://zcash.github.io/pqzcash/proof-systems/kishu/made-of.html)
- [Akita PCS source and security status](https://github.com/LayerZero-Labs/akita)
- [Akita announcement](https://layerzero.network/blog/introducing-akita)
- [Binius64 source, example circuits, and ZK APIs](https://github.com/binius-zk/binius64)
- [RFC 9180: Hybrid Public Key Encryption](https://www.rfc-editor.org/rfc/rfc9180.html)
- [Hekate source and explicit non-production warning](https://github.com/oumuamua-labs/hekate)
- [Hekate ML-KEM proof statement, performance, security, and license](https://oumuamua.dev/primitives/encryption/mlkem)
- [RISC Zero proof-system receipt types](https://dev.risczero.com/proof-system/)
- [RISC Zero installation targets](https://dev.risczero.com/api/zkvm/install)
- [RISC Zero audit summary](https://github.com/risc0/rz-security/blob/main/audits/README.md)
- [HPKE ML-KEM extension draft](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/)
- [HPKE ML-KEM extension draft -05](https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-05)
- [Rust `hpke` crate 0.15.1 implementation and security notes](https://docs.rs/crate/hpke/0.15.1/source/README.md)
- [Binius64 client-side proving benchmark and reported security parameters](https://hackmd.io/@clientsideproving/Q2-2026-report)
- [Irreducible's Binius64 announcement and stated roadmap](https://www.irreducible.com/posts/announcing-binius64)
- [MatRiCT+ (IEEE S&P 2022)](https://doi.org/10.1109/SP46214.2022.9833655)
- [MatRiCT+ authors' reference implementation](https://gitlab.com/raykzhao/matrict_plus)
- [Monero Research Lab: fully post-quantum privacy discussion (5 December 2026)](https://github.com/monero-project/research-lab/issues/167)
- [Public MatRiCT/MatRiCT+ toy implementation and its limitations](https://github.com/GoldSaintEagle/RingCT_Implementation)
- [Lether (ACM CCS 2026)](https://doi.org/10.1145/3830454.3832716)
- [Shielded Labs: Introducing Epoch](https://shieldedlabs.net/epoch-post-quantum-shielded-pool/)
- [Post-Quantum Zcash design repository](https://zcash.github.io/pqzcash/)
- [Post-Quantum Zcash design status and adoption caveat](https://zcash.github.io/pqzcash/)
- [Zoodles spend authorization, nullifiers, lineage, costs, and open status](https://zcash.github.io/pqzcash/zoodles.html)
- [Orchard nullifier uniqueness design background](https://zcash.github.io/orchard/design/nullifiers.html)
- [RustCrypto ML-DSA 0.1.3 security notice](https://docs.rs/ml-dsa/0.1.3/ml_dsa/)
- [RFC 9958: Post-Quantum Cryptography for Engineers](https://www.rfc-editor.org/rfc/rfc9958.html)
- [RandomX design rationale](https://github.com/tevador/RandomX/blob/master/doc/design.md)
- [RandomX v2.0.1 specification](https://github.com/tevador/RandomX/blob/master/doc/specs.md)
- [Quantum advantage on proof of work (Array, 2022)](https://doi.org/10.1016/j.array.2022.100225)
- [On the insecurity of quantum Bitcoin mining (International Journal of Information Security, 2020)](https://doi.org/10.1007/s10207-020-00493-9)
