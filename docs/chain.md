# Header and chain engine: implementation and limits

**Status: offline chain engine with a real v6/Ironwood verification backend;
production qualification remains incomplete. DurableChain adds replay-backed storage.**
`monario-chain` connects real RandomX and ASERT to headers, contextual monetary
checks, cumulative-work selection and reversible UTXO transitions. It has no
network, miner, genesis constructor or wallet. See storage.md for durable state. No genesis was
generated to test it.

Collateral registration and archival service accounting are integrated into block
validation and reversible state; see [service registry](service-registry.md).
The canonical block codec enforces an absolute 5,000,000-byte ceiling even when a
caller supplies looser resource limits. The validator permits miners to claim the
full scheduled subsidy and all validated fees, independent of service records.

Use `monario_v6::V6Verifier` as the transaction backend. `UnavailableV6` is an
explicitly rejecting diagnostic implementation. Synthetic accepting validators
and PoW substitutes exist only in the crate's private `cfg(test)` module. Public
`Chain::submit` always calls actual RandomX. There is no feature flag for bypassing
PoW. An application-supplied `TransactionVerifier` is trusted consensus code,
not an untrusted plugin or a receipt obtained from a peer.

## Header contract

The development wire format is exactly 144 bytes, with no Equihash solution:

| Offset | Size | Meaning |
|---|---|---|
| 0 | 4 | Version 1, little-endian |
| 4 | 32 | Parent identifier, raw digest bytes |
| 36 | 32 | Transaction Merkle root |
| 68 | 32 | Protocol header commitment |
| 100 | 8 | Unix timestamp, little-endian, at most `i64::MAX` |
| 108 | 4 | Canonical compact target, little-endian |
| 112 | 32 | Nonce bytes |

Unsupported versions, malformed targets and trailing/truncated bytes fail.
The version identifies the implemented development encoding; it is not a future
activation or an assertion that the wire protocol has been audited/frozen.
No display-endian reversal is performed implicitly.

For SHA256d = SHA256(SHA256(bytes)):

- Block ID: SHA256d(`Monario/block-id/v1\0` || chain_id || header).
- RandomX preimage: `Monario/pow/v1\0` || chain_id || header.
- Seed: SHA256d(`Monario/randomx-seed/v1\0` || chain_id || root_id || ancestor_id).

Domains are ASCII with one trailing NUL; each ID is 32 bytes. All variable
positions have fixed widths. Chain ID is a required externally selected
constant; no final launch chain identifier is selected. Address namespaces and
receiver formats are specified separately in addresses.md.
The cheap block ID is never used as the PoW digest.

The transaction Merkle tree uses verifier-derived transaction IDs and SHA256d
pair hashes, duplicates only an odd final leaf, and rejects real equal siblings
before duplication. The header commitment is computed by the transaction
backend, including authorization and required history data. We do not replace
Zcash's commitment definition with an invented generic hash.

## Contextual header rules

The supplied Root is authenticated external root metadata with an empty ledger
and zero accumulated work. It is not accepted from a peer. No root block or nonce
is generated. Root validation/genesis specification is still a separate task.

The first child must use configured initial_bits. Later targets come from ASERT
with spacing 90 seconds, anchor height 1, the configured initial target and root
timestamp as the anchor-parent time. Branch height and parent timestamp come
from accepted ancestry. Child time never determines that child's target.

Timestamps must exceed the median of up to eleven branch ancestors. A timestamp
beyond node_clock + configured_future_allowance returns FutureTime, which is
retryable. There is no inherited 90-minute median-time upper bound. The caller
must supply its own trusted clock, never a peer's clock value.

Seed ancestor height follows the PoW crate's configured interval/lag rule. The
ancestor is resolved on the candidate's actual branch. At equal heights on
different forks, different ancestor IDs produce different seeds. First-block
verification uses the already-provisioned root ID without a circular dependency.
Genesis's own PoW seed remains unspecified because genesis is not implemented.

Only one RandomX cache is retained per Chain. Seed switching drops the old cache
before allocating a replacement. A future service still needs scheduling,
per-peer quotas and cancellation; this synchronous engine cannot prevent an
application from accepting an unlimited stream of expensive jobs.

## Transaction and accounting boundary

Blocks may arrive as a Header plus transaction byte slices, or as a bounded
canonical payload passed to `submit_encoded`. Payloads contain the 144-byte header,
a minimal CompactSize count and concatenated self-delimiting v6 transactions.
The codec checks exact boundaries and resource limits before full validation;
the backend still authenticates exactly one canonical transaction per slice.
See wire.md for framing/preflight rules. Network transport is not implemented.

Before returning VerifiedTransaction, a production backend MUST check:

- Canonical parsing, full byte consumption and selected transaction version.
- Network/branch signing domain, locktime and expiry rules.
- Transparent script and signature authorization using the supplied branch view.
- Accurate coinbase detection and embedded height.
- Exact transaction ID and authorization digest derivation.
- Corrected-key Ironwood proofs, spend and binding signatures. Legacy shielded
  bundles are rejected. The chain checks anchors, nullifiers and pool transitions.

The chain engine separately checks:

- Exactly one coinbase, in first position, with the actual height and no PrevOuts.
- Input/output presence; bounded counts/scripts/serialized body size.
- Transaction-ID uniqueness across the candidate branch.
- Existing UTXOs, unique inputs, branch-correct availability and coinbase maturity.
- Checked input/output sums, nonnegative fees and no output collisions.
- Coinbase value <= subsidy(height) + fees, with no mandatory allocations.
- Net ledger value change = coinbase outputs - fees, capped by the monetary limit.
- Transaction root and backend-derived header commitment.

New outputs may be spent later in the same block, subject to coinbase maturity.
Underclaimed fees can decrease the ledger's total. The total accounts for both
transparent UTXOs and the public Ironwood pool balance, not economic circulating
supply or recoverable private keys.

Nonempty legacy shielded bundles fail UnsupportedShielded. Verified Ironwood
effects update an actual depth-32 Orchard-family commitment frontier, the public
pool balance and nullifier set. Only parent-history anchors are accepted; roots
formed earlier in the same block are not added to the anchor set. All effects
are included in reversible deltas. See v6.md for the signed conservation equation.

The current contextual tests exercise the proposed transparent-only coinbase
policy and explicit configurable maturity. Final protocol review must confirm
that policy and the deliberate removal of upstream forced coinbase shielding.

## Fork choice and atomic reorganizations

Only fully checked candidates enter the index. Work is the sum of exact
floor(2^256/(target+1)) values, never height, claimed difficulty or the block ID.
BigUint avoids wraparound; with u64 height the sum needs at most 320 bits.
Equal-work branches are retained without switching the current tip. This local
tie policy provides stability; it is not finality.

The engine locates the common ancestor, stages active-branch undo deltas, then
stages candidate-branch redo deltas in chronological order. It validates the new
body against that view. Delta applications check their before-values, including
supply, UTXOs and transaction IDs. A state mismatch aborts before commit.

Overlays record only changed keys over an immutable active ledger. They do not
clone the full UTXO set for each block. A valid side branch stores a reversible
delta without altering active state. A strictly heavier valid branch commits
the net staged changes and tip under exclusive mutation. Invalid bodies,
overclaims, bad proofs, bad commitments and invalid reorgs do not mutate the
active ledger or poison the accepted-block index. Allocation exhaustion remains
a process-level failure, not a recoverable storage transaction.

There is no 1,000-block finality cutoff. All retained ancestors can be traversed.
Headers, work, archive summaries and shielded roots are retained for every
accepted block, so the chain keeps growing. Undo deltas are retained only for the
most recent `retained_blocks` window; a fork that would need an evicted delta is
refused locally with `ReorgTooDeep` before any state mutation. This is an
operational window, not a consensus rule, and it never labels a heavier chain
invalid. `set_retained_block_limit` only changes that local window. Branch
traversal is linear in reorg/ancestor depth; a disk-backed header index for
very large chains still requires implementation. Authenticated state
checkpoints avoid historical transaction/proof replay; see storage.md for trust
requirements, resource bounds and remaining scale qualification.

Chain itself is atomic in memory. DurableChain records validated events before
memory publication and reconstructs state on restart; see storage.md for its
transaction/recovery contract and operational limitations.

Accepted blocks retain bounded public fee metadata for each non-coinbase
transaction: exact fee atoms and canonical transaction byte length. The metadata is
not consensus state and does not affect validation, supply or reorg choice.
`Chain::recent_fee_samples(blocks, max_samples)` walks only the selected branch,
newest block first, and is bounded by both arguments. It is intended for offline
fee estimation, not mempool policy or inclusion guarantees. Checkpoint restores
expose only the validated tail they actually replayed.

## Test evidence

All accepting synthetic transactions and skipped PoW checks are private test
fixtures. They do not demonstrate valid Zcash proofs or create spendable coins.
No nonces are searched. A separate test exercises real RandomX rejection on a
fixed header preimage and verifies that the unavailable backend fails closed.

Tests cover exact encoding, domain separation, malformed lengths/versions,
Merkle mutation, parent/target/time checks, future-time retry, coinbase placement,
height, maturity, duplicate spends/IDs, amount conservation and underclaims,
commitment corruption, callback rejection, wrong-branch inputs/difficulty/seeds,
equal-work stability, a shorter heavier fork, invalid-reorg atomicity, undo
corruption, resource exhaustion/retry, independent replay equivalence, and a
1,002-block disconnection followed by a 1,003-block alternative branch.

Missing release gates include broader wallet/private-spend interoperability,
large-chain recovery qualification, sustained property/fuzz
testing, cross-platform qualification and independent consensus review.
