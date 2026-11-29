# Shielded verification limits

Block size alone does not bound zero-knowledge verification work. A block well
under the 5,000,000-byte cap can carry hundreds of Ironwood actions and many
independent bundle proofs. These limits are **consensus rules**: they are
deterministic functions of the canonical transaction contents, never of
wall-clock time, hardware, or a peer's claim. Every node accepts or rejects the
same block regardless of how fast its machine verifies proofs.

The design is inspired by Zcash ZIP 218 (separate limits for shielded
verification complexity), but the numbers are Monario's own and must be
re-benchmarked before a release (see below). They are not a copy of Zcash's
limits.

## Rules

| Constant | Value | Meaning |
|---|---|---|
| `MAX_ACTIONS_PER_TRANSACTION` | 64 | Ironwood actions in one transaction |
| `MAX_ACTIONS_PER_BLOCK` | 70 | Total Ironwood actions in a block |
| `PROOF_COST` | 100 | Cost units per shielded bundle (proof + binding signature) |
| `ACTION_COST` | 20 | Cost units per action (authorization, nullifier, commitment, circuit) |
| `MAX_COST_PER_TRANSACTION` | 1,380 | `PROOF_COST + ACTION_COST * 64` |
| `MAX_COST_PER_BLOCK` | 1,500 | Total deterministic verification budget per block |

A transaction with `a > 0` shielded actions costs `PROOF_COST + ACTION_COST * a`;
a transaction with no shielded data costs zero. The budget therefore bounds both
the number of bundle proofs and the total action count, without depending on
execution time. `MAX_ACTIONS_PER_BLOCK` is exactly the number of actions one
bundle can afford under the budget, so the structural cap and the cost model
cannot silently diverge.

`MAX_ACTIONS_PER_TRANSACTION` and `MAX_COST_PER_TRANSACTION` are enforced when a
transaction is staged, so they also apply to mempool admission. The block totals
are enforced during template assembly, mempool selection and full body
validation. Mempool selection skips packages that would exceed the budget and
tries smaller ones; a candidate that still exceeds it is rejected by
`validate_body`, so a miner can never produce an accepted block that the budget
forbids.

## Why these numbers

`monario-v6` contains an ignored release-mode benchmark
(`shielded_verification_cost_benchmark`) that builds bundles with 1, 2, 4, 8, 16
and 32 actions and times proof verification plus per-action authorization. The
run below pinned the process to **one CPU** (`ProcessorAffinity = 1`) on an
**Intel Core i9-14900K, release, 64 GiB RAM**:

| actions | total verification |
|---|---|
| 1 | ~86 ms |
| 2 | ~97 ms |
| 4 | ~130 ms |
| 8 | ~199 ms |
| 16 | ~289 ms |
| 32 | ~581 ms |
| 64 | ~997 ms |

Least squares over these points is `74.3 ms + 14.64 ms/action` on two pinned
cores (Intel Core i9-14900K). The verifier is single-threaded, so the second core
only reduces scheduling noise; it does not parallelize proof verification. The
marginal cost rises from about 11 ms/action (1 to 2) to 15 ms/action (32 to 64),
so the linear model is conservative at the cap. `PROOF_COST = 100` and
`ACTION_COST = 20` model 1,380 units for a maximal 64-action transaction against
roughly 1.0 s measured; the fitted 70-action block is about **1.10 s**, small next
to the 90-second interval and leaving room for a slower node. Size is not the
binding constraint: 64 actions and one proof occupy only tens of kilobytes.

**Provisional status.** This benchmark was run in release mode on a high-end
desktop (Intel Core i9-14900K), not on the intended modest reference hardware, and
no independent review has confirmed it. The constants must be re-measured on that
hardware before a release, and any change is a consensus change requiring a
coordinated upgrade. The limits are a predictable work ceiling, not a proof of
resistance to every denial-of-service strategy, and they do not replace full
consensus validation.

## Interaction with other limits

- The v6 verifier still rejects a bundle with more than 4,096 actions before
  returning effects; the consensus cap of 64 is stricter.
- The configured `outputs_per_transaction` and byte limits still apply
  independently.
- The limits are independent of `retained_blocks`, pruning, header eviction and
  the incidental hardware used by any node.
