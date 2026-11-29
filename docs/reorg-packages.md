# Pending package recovery across a reorg

When a confirmed transparent parent is disconnected, its still-pending children
must wait until the parent has been restored and validated. Checking the children
only before resurrection previously discarded valid descendants.

`Mempool::synchronize` now rebuilds in three bounded stages:

1. Revalidate existing entries in their original dependency order. Ready entries
   retain their existing priority. If detached candidates exist, defer only entries
   rejected with `MissingInput`, including the verifier's missing-input variant.
2. Admit detached transactions in oldest-block order using ordinary admission.
   The existing count/byte resurrection limits and truncation report still apply.
3. Retry deferred existing entries once, in their original order, through ordinary
   admission. Report final failures; never keep retrying an absent or invalid parent.

This restores a parent followed by its pending child and grandchild. Each existing
entry receives at most two admission attempts; each detached candidate receives
one. With E existing entries and D detached candidates, the maximum is 2E + D,
subject to the existing pool/resurrection ceilings. Deferred entries borrow the
old bounded entry list; no second copy of their raw payloads is retained.

Only missing-input failures are deferred. Invalid authorizations, expired
transactions, invalid private anchors, capacity failures and other errors do not
gain a retry from this mechanism. A deferred entry still needs every signature,
proof, input, maturity, fee, conflict, collateral-service and balance check to pass
on its final admission. Restored bytes never become transferable validity receipts.
Private pending commitments still do not authorize new anchors.

A spend confirmed on the winning branch can invalidate the detached parent and
all its descendants. They are rejected without partial effects or retry loops.
Ready existing entries precede detached candidates; deferred descendants follow
them. This is reconciliation policy, not replacement by fee or a new consensus
ordering rule. Explicit removal without detached candidates keeps its existing
behavior: unavailable descendants are dropped immediately.

The replacement pool is published only after rebuilding. Mempool contents and
retry state remain ephemeral. A crash restores the durable validated chain and an
empty pool; recovered signed bytes require fresh admission in dependency order.
Wallet claims are not released, and no storage format, wire protocol, consensus
parameter, listener or CLI option changes.

## Verification

The initial regression retained one entry instead of the expected three. Synthetic
verifier call counters bound retries and cover winning-branch conflicts and an
invalid existing payload. Real-v6 node tests cover descendant recovery, conflict
rejection, selection fees, full block revalidation and process death before/after
the final heavier-block import. Restart tests check durable height, empty transient
state and fresh dependency-ordered admission before subsequent block validation.
These process-death cases supplement existing storage transaction crash tests;
they do not simulate termination at every machine instruction.

Qualification passed 225 targeted tests on Windows and 222 on rootless isolated
Linux: 91 chain, 114/111 OS-specific node-library, 18 verifier and two node
executable tests per platform. Two existing verifier fixture generators remained
ignored while stored fixtures were verified. Other workspace targets were compiled,
not all rerun. Formatting, strict Windows workspace Clippy and all 156 pinned
RandomX source checks passed. Final scans checked 183 release artifacts per platform
for local UTF-8/UTF-16 paths; the five changed source files matched byte-for-byte.

Tests use fixed-nonce validation and memory-only node operations. No genesis,
nonce search or live network is launched. Production-scale reorg throughput and
independent review remain outstanding.
