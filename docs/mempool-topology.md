# Bounded unconfirmed transaction families

Local mempool admission now limits each transaction to 64 unconfirmed ancestors
and 64 unconfirmed descendants, counting the transaction itself in each limit.
These fixed limits complement the existing total count, byte, input and effect
ceilings. They bound individual dependency families without reducing the total
pool to 64 entries. A policy rejection returns the existing `Capacity` error.
This is not a consensus rule: an otherwise valid block may contain a longer chain.

Parents come from authenticated spent transparent outpoints whose creating
transactions are already pending. Repeated references and shared transitive
ancestors count once. Merging individually acceptable chains still checks their
complete unique ancestor union. Adding a descendant checks every ancestor's
current descendant count, including a distant root. Private commitments still
cannot become pending anchors; their existing confirmed-anchor checks apply.

Topology checks happen after ordinary canonical, signature/proof, fee, conflict,
balance and service verification, before committing the pending overlay or input
claims. Rejection changes no entries, counters or cached effects. Only successful
overlay application increments the affected ancestors, once each, and initializes
the new transaction's descendant count to one. Independent transactions need no
ancestor walk. Dependent checks reuse the bounded pending-ID index, visit at most 64
distinct ancestors before rejecting, and update only their checked entry indices.
Existing global input/effect limits also bound dependency edges. This does not
replace the node's cryptographic-work and transport quotas or prove a RAM limit.

Removal and every chain-tip reconciliation rebuild counts through full ordinary
admission. Confirmation removes a pending ancestor from the family; surviving
children can use the freed slot. Removing a parent drops unavailable descendants
and frees their slots. A reorg can resurrect a previously confirmed parent and
make the full family too large again. Normal deterministic rebuild order retains
entries that satisfy policy and reports rejections without trusting old counts
or block membership as a pending-validation receipt.

The existing 25-entry ancestor-package scoring cap is unchanged: admitted ancestor sets
of 26 through 64 entries still use the existing dependency-ready individual-score
fallback where applicable. This component adds no replacement, eviction, new fee,
wallet cancellation or claim release. A saturated family can prevent another
child's admission until confirmation or removal frees capacity; a higher fee does
not bypass it. Signed transactions rejected by local policy remain subject to
ordinary block consensus checks and retain their wallet claims.

Family counts are never serialized. Process death discards the entire mempool;
restart recovers the validated chain and revalidates exact transaction bytes on
new admission. Tests cover both boundaries, diamond deduplication, distant-root
descendants, multi-parent unions, atomic rejection, independent capacity, slot
recovery, real-v6 confirmation/reorg, a valid 65-transaction block, and abrupt exit
after rejection or committed confirmation. All use fixed-nonce verification or
test-only consensus fixtures, with no genesis, nonce search or live network launch.

## Qualification

290 targeted tests passed on Windows and 287 on isolated Linux: 102 chain,
167/164 OS-specific node-library, 19 verifier and two node executable tests. All
seven new test entries passed, including the abrupt-exit worker exercised by
its parent. Two existing expensive verifier fixture generators remained ignored;
other workspace targets compiled but were not executed in this qualification.

Formatting, strict Windows workspace Clippy, 156 pinned RandomX checks and final
local-path scans of 183 release artifacts per platform passed. All six changed
Rust files match byte-for-byte across the validation copies. These component
checks do not establish production readiness, independent audit or load limits.

After the index reuse change, seven targeted topology test entries passed on
each platform, including reorg and crash cases. Strict Windows workspace Clippy
and scans of 183 release artifacts per platform passed; the full suites were not
rerun for this change.
