# Bounded ancestor-aware transaction selection

`Mempool::select` now ranks an admitted transaction together with its unselected
transparent ancestors. A high-fee child can raise its low-fee parent's priority.
The original regression selected 21 atoms of fees with two transaction slots;
the valid parent/child package pays 51 atoms in those same slots.

This is local candidate-selection policy. It changes neither consensus nor
admission, replacement, relay or wallet signing rules. Every member must already
pass ordinary admission and its minimum absolute fee. This component does not
add package admission, replacement by fee or a wallet fee-bump command.

## Scores and ordering

Dependencies come from validated transparent input outpoints. The cached entry
order must remain topological; missing/backward parent references return `Stale`.
Each small candidate contains itself and a deduplicated, topologically ordered
ancestor set. Its score is total remaining fees divided by remaining canonical
bytes. Ratios use exact bounded u128 cross-products, with ascending candidate
transaction ID as the tie-breaker. No floating point or externally supplied fee
estimate is used.

Selecting an ancestor removes its fee and bytes from all affected remaining
scores. A child cannot keep borrowing a fee already counted in the selection.
Shared ancestors appear once in package bytes, effects, fees and validation.

Ancestor scoring covers at most 25 entries per candidate, including itself.
Larger initial ancestor sets retain dependency-ready individual scoring: they
become eligible once their direct parents have been selected. They are not
promoted to package mode later within that call. This bounds scoring work and
does not itself impose a consensus ancestry limit. Admission separately applies
[64-entry ancestor/descendant family limits](mempool-topology.md); families above
25 and within those limits retain the individual-scoring fallback.
The policy is deterministic greedy selection, not global revenue maximization.

## Atomic validation and limits

Each candidate package is staged into a disposable overlay in dependency order.
Every remaining member passes full contextual verification, including its actual
ID and fee matching the admitted entry. The entire selected service-record set is
checked against the trial transaction effects. Only a fully successful package
updates selection state, fee totals and chosen bytes. A failed child cannot leave
its low-fee ancestors partially selected on the strength of that child's fee.
Those ancestors may still compete independently afterward.

Exact byte/count checks include the header, full coinbase reserve and CompactSize
count growth. A package that cannot fit is skipped atomically. Invalid dependencies
block dependent candidates. Diagnostic skip reasons may differ from the old
individual-ready policy: a package can be marked `Capacity` before an ancestor is
later found invalid. No diagnostic is a transferable validity receipt.

For N admitted entries, selection performs at most 2N transaction-staging attempts.
The limit includes repeated attempts in failed overlapping packages. Exhaustion
drops the current trial, keeps prior valid selections and marks unprocessed work
with capacity skips. Each candidate stores at most 25 membership references and
contributes at most 25 reverse references. A shared ancestor's reverse list can
be larger; total references remain bounded by 25N in each direction, plus the
existing bounded dependency graph. Queue
updates touch affected cached candidates; there is no unbounded ancestor walk or
recursive proof retry. Existing pool count/byte/input/effect limits still apply.
Validation working memory, service checks and native proof latency remain relevant
to operational qualification; this is not a RAM or throughput guarantee.

The final block builder independently repeats normal validation, derives fees and
enforces subsidy, full miner fee claims and inflation checks. Private anchors remain tied
to confirmed chain state; pending commitments gain no anchor authority.

## Reorgs and crashes

Scores, membership sets and trial overlays are local to each selection call.
Selection changes neither the pool, durable chain nor wallet claims. A tip/profile
mismatch is rejected before scoring. Normal reconciliation revalidates retained
and resurrected bytes and rebuilds dependency links on a new branch. New work is
prepared from that current pool; old work still obeys existing stale-parent rules.

After process death the mempool is empty and no score or selection receipt is
restored. Recovered bytes need fresh admission before new selection. No signatures
are created here and no wallet claim is released.

## Verification

Synthetic tests cover fee uplift, exact marginal repricing, multiple parents,
diamond dependencies, ID ties, atomic failure rollback, long-chain fallback and
an adversarial case that exhausts exactly the 2N verification budget without any
partial selected effects. Existing compact-count, capacity, service exclusion and
stale-profile checks remain covered.

Real-v6 tests exercise the offline work pipeline with competing transactions,
parent confirmation, a heavier reorg, restored package selection, rejection of
stale work and full fixed-nonce block validation. A child exits after preparing a
package; reopening preserves the chain, discards ephemeral scores/pool state and
requires fresh admission before selecting and validating again. Existing real
signed/private fixtures remain in the broader node/verifier suites.

Qualification passed 256 targeted tests on Windows and 253 on rootless isolated
Linux: 98 chain, 138/135 OS-specific node-library, 18 verifier and two node
executable tests per platform. Two existing verifier fixture generators remained
ignored while stored fixtures were verified. Other workspace targets were compiled,
not all rerun. Formatting, strict Windows workspace Clippy and all 156 pinned
RandomX source checks passed. Final scans checked 183 release artifacts per
platform for local UTF-8/UTF-16 paths; all seven changed source files matched
byte-for-byte.

No genesis, nonce search or live network is launched. Large-pool benchmarking and
independent production review remain outstanding.
