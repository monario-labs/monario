# Bounded transaction catch-up

The explicitly driven node runtime relays its current validated mempool to ready
peer sessions, including peers connected after admission. Local submission and
peer admission still use the real transaction verifier before bytes become relay
candidates. No new wire messages, consensus rules, listeners or background
workers are introduced. Networking still requires the existing explicit opt-in;
constructing a node or building/testing this component starts no live network.

## Scheduling and validation

`Node::tick` performs maintenance after incoming-message work and block-sync
scheduling. It queues at most one transaction frame per call, rotating the first
eligible peer across successful sends. Block synchronization and pending block
requests take priority. A peer must have completed the protocol handshake and
advertised the node's current locally validated tip before catch-up is attempted.
A peer's advertisement never proves its own validation, acceptance or chainwork.

Mempool iteration returns verified effects IDs and exact stored authorization
bytes, bound to the pool's current tip/profile and poison state. It borrows bytes
in admission/dependency order. Never-offered entries use this order; due retries
use oldest-hint order with dependency order for equal times. Only the next
candidate's bytes are copied, after checking
queue capacity. Private transactions use the same opaque canonical-byte path;
receivers independently check signatures, proofs, anchors, nullifiers, inflation
constraints and all other ordinary admission rules.

The existing transaction-frame cap is 2,000,000 bytes (or a lower profile limit),
separate from the 5,000,000-byte block cap. If the next pending transaction exceeds
that frame cap, catch-up pauses at that entry until it is confirmed or removed;
later entries are not sent ahead of it, including potentially dependent service
transactions. The tick does not fail and no bytes are truncated or marked sent.
Profiles expecting complete mempool propagation must stay within this existing
transaction transport bound.

The existing bulk-byte and send-buffer budgets and 32-frame per-peer queue cap
apply. Queue pressure leaves the transaction eligible for a later maintenance
call. A session records an ID only after successfully queuing its bytes, or after
accepting that transaction from the same peer. These hints avoid ordinary echoes
and duplicate catch-up. They are bounded by the live runtime pool, at most 1,024
IDs per peer; transactions removed during chain reconciliation are forgotten,
including for the block-download source temporarily outside the peer map.
Hints now carry monotonic timestamps. Exact retained bytes become eligible again
after ten minutes, sharing all normal quotas, spacing and block priority. Valid
receipts refresh only their own hint; failed queue attempts do not. See
[bounded reannouncement](transaction-reannouncement.md) for fairness and retry limits.

Per-peer sends reuse the configured transaction-check share:
`max(1, ceil(tx_checks_per_window / configured_peer_slots))` per ten seconds.
Frames are also spaced by at least `ceil(10000 / share)` milliseconds, since
remote rate windows need not align with local windows. This is a conservative
local scheduling policy, not a negotiated remote processing allowance. Different
peer policies, other traffic and congestion may still cause rejection. Current
CLI limits allow 16 checks per ten seconds with 32 configured peer slots, so this
share is one transaction per ten seconds per peer. Large-pool catch-up is slow
under those conservative pre-launch limits; this is not a throughput guarantee
or production-scale load qualification.

Tip notifications are retried under control-queue pressure. Download sources also
receive the downloader's new tip, allowing catch-up to proceed after block sync.
An ID advertised as a tip does not bypass block or transaction validation.

## Reorgs, disconnects and crashes

Confirmed, conflicting or expired transactions leave the relay candidate pool
through ordinary mempool reconciliation. A disconnected valid transaction that
is resurrected after a reorg can be offered again. Frames already queued before
a tip change are not a validity promise and are not rewritten mid-stream;
receivers must validate them against their own current state.

Queued bytes and session hints are ephemeral. A partial write, disconnect or
process death creates no durable delivery receipt. Restart reconstructs the
validated chain, starts with no peer sessions or mempool, and uses the existing
explicit inbox replay/resubmission mechanisms to recover signed transactions.
New sessions can catch up from whatever has been re-admitted to the pool.
Nothing signs again, cancels a transaction or releases wallet claims here.

This is best-effort gossip without transaction-acceptance acknowledgments.
Queuing, transmitting, and local inbox admission do not prove remote delivery,
remote mempool retention or blockchain confirmation. Use validated transaction
status for chain inclusion. Automatic periodic wallet rebroadcast, peer discovery,
fee negotiation and traffic-analysis protection remain separate requirements.

## Tests

In-memory peers synchronize real fixed-nonce validated blocks, then receive a
previously admitted parent/child package in dependency order without echoes.
Other tests cover bulk/send/queue exhaustion, failed tip announcements, timed
retry, peer fairness, handshake/tip gates, active and pending block priority,
confirmation/removal, reorg resurrection and oversized-parent handling. The
oversized-parent regression fails before the wire-cap preflight and passes after
it; its child becomes relayable after parent confirmation. A child process dies
midway through
a queued frame; reopening preserves the durable tip, discards session hints and
allows explicit resubmission. Existing security, encrypted-transport, CLI signal,
storage, submission and private transaction tests are included in the targeted
qualification. No socket is bound or connected and no nonce is searched.

The targeted run includes chain, node and wallet CLI suites on Windows and in a
rootless Linux filesystem/PID/network sandbox. Two existing long wallet fixtures
(102-block full CLI construction and 3,840-block archival proofs) are excluded;
remaining workspace targets are compiled, not all rerun. Release artifacts are
scanned for local UTF-8/UTF-16 paths. Independent audit, clean-system release
rebuilds and operational/load qualification remain necessary before deployment.

Qualification totals are 228 unique tests on Windows and 225 on Linux: 85 chain
checks per platform, 83/80 OS-specific node checks, 56 wallet CLI checks and four
executable checks. After the oversized-parent guard, the full node/wallet suites
were rerun; the unchanged chain suite had already passed. Formatting, strict
Windows workspace Clippy and all 156 pinned RandomX source checks passed. All
183 release artifacts per platform passed the final local-path scans. Qualified
source files match byte-for-byte across the two platforms.
