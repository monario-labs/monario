# Offline mining work and transaction selection

`monario_node::mining` is an explicitly called library interface and portable work
format. It creates no chain, genesis, worker thread, listener or network connection.
The separate explicitly invoked [CPU worker API](cpu-worker.md) can search bounded
nonce ranges, and the `mine` command provides an explicitly activated standalone
local CPU miner over an existing validated chain. Bounded [pool framing,
sessions, encryption and durable share credits](pool-protocol.md) are library
primitives; no live pool server/client driver, pool CLI, RPC server or Stratum
V2 interoperability is implemented.

## Work exchange

1. Call `Node::prepare_work(Request, Clock)` against an existing validated node.
   The request supplies a transparent Monario receiving address, the expected
   address namespace, candidate timestamp and public coinbase extra data. The
   namespace must come from trusted application configuration: chain profiles do
   not currently contain an address-network field. Private coinbase destinations
   and foreign-network addresses are rejected. No wallet or signing key is needed.
2. Retain the returned `Work` and its `id()`. `encode()` exports a bounded public
   packet. `seed()`, `target_le()` and `pow_preimage()` give the chain-derived
   RandomX v2 seed, little-endian target and exact hash input. Only the final 32
   bytes of the preimage are the nonce. Target comparison is unsigned little-endian
   digest <= target. Do not substitute the cheap block ID for RandomX.
3. A worker returns the original job ID and a 32-byte nonce. The application must
   match that ID to its retained work before calling `Node::submit_work`. The
   interface accepts no worker-selected transactions, coinbase, target or seed.
   Submission repeats canonical, contextual, RandomX, ASERT, signature/proof,
   inflation and node-payment validation through the existing durable import path.
4. A new block is committed before mempool reconciliation and existing best-effort
   peer announcements. The method opens no transport. A changed parent returns
   `Stale`; prepare new work after any tip change. An already validated exact block
   returns `AlreadyKnown`, including an orphaned known block, without changing
   branch selection or allocating another reward.

The packet is `MONJOB01` (8 bytes), consensus profile (32), RandomX seed (32), then
one canonical zero-nonce block payload. Its maximum is the selected block limit
(at most 5,000,000) plus 72 bytes. Job ID is SHA-256 of
`Monario/mining-job/v1\0 || packet`, with a literal terminating NUL in the domain.
This is an integrity identifier, not an operator signature or authorization.
Preserve/check the original ID through a trusted channel; consensus validity alone
does not authorize a substituted valid job or a different miner payout.

`Work::decode(source, packet, now)` bounds and frames untrusted bytes, verifies the
profile, reconstructs the retained parent branch, repeats full candidate assembly,
checks the expected seed/header and requires exact canonical bytes. It does not
perform PoW. Old work may decode for lost-acknowledgment recovery, but submission
of a new block still requires its parent to be the current tip. A valid retimed
candidate has a different job ID and needs new nonce work. Unknown parents,
nonzero stored nonces, invalid fields, proofs, trailing bytes and oversized packets
are rejected. No disk-supplied validation flag is trusted.

## Selection policy and limits

`Mempool::select(chain, coinbase_reserve)` requires the same validated tip/profile
as admission. Dependencies are derived from validated transparent input outpoints;
reconciliation rebuilds them after tip changes. The selector ranks bounded ancestor
packages by remaining fee per canonical byte, compares exact u128 cross-products
and breaks equal rates by ascending candidate ID. Selected ancestor fees/bytes
are removed from remaining scores. Larger initial packages retain dependency-ready
individual scoring. See [package selection](package-selection.md) for the 25-entry
scoring cap, atomic rollback and 2N transaction-validation work limit.

Each candidate package is reverified in a disposable overlay. Failure preserves selected
state and the original mempool. The complete chosen service-record set is checked
against candidate transaction effects. Selection records verified fees and explicit
capacity/invalid/dependency skips; it never trusts portable admission receipts.
The final block builder independently repeats ordinary validation and derives the
full subsidy and validated-fee claim from the resulting branch state.

Byte accounting includes the header, full coinbase reserve and actual CompactSize
count growth, as well as the transaction-count limit. Work preparation reserves
the canonical miner output. This may leave a small amount of unused space. Existing
per-transaction bounds, 64-service-record cap and 5,000,000-byte block ceiling
remain consensus checks. Admission minimum fees remain local policy.

This bounded greedy policy is deterministic, not global maximum-fee optimization.
An admitted high-fee child can boost its low-fee parent's selection priority.
Selection handles the bounded admitted pool, not arbitrary
unbounded transaction lists. Proof verification and working copies still consume
CPU/RAM; expose this API only to trusted local callers until separately adding
authenticated RPC, quotas and scheduling. This is not a remote peer request handler.

## Recovery and verification

Work preparation/decoding does not modify the ledger, mempool, wallets or durable
chain. The node's monotonic-clock bookkeeping still applies. Export storage is the
caller's responsibility: publish complete files atomically and retain job IDs
independently if authenticity matters. Truncated exports are errors. No work table,
nonce-search state or new wallet reservation is persisted. After restart, load the
job with full validation; the existing mempool remains ephemeral and transactions
must be resubmitted/replayed as before.

Tests cover deterministic ready ordering, dependency exclusion, fee/ID ties,
capacity, the CompactSize 253-count boundary, stale profiles, invalid parents,
service registration, foreign addresses, malformed packets, timestamps, real
shielding/private-transfer/withdrawal proofs, fixed-nonce insufficient PoW,
best-chain changes, reorg resurrection, restart and duplicate acknowledgment.
Child processes die after partial export, after preparation before submission and
after durable submission. Reopening preserves the old or committed chain and
retry cannot issue a second reward. Existing storage tests cover SQLite commit
atomicity. Tests use public seeds, external synthetic root metadata and fixed zero
nonces; no nonce search, genesis, listener or live peer connection is involved.

Final validation passed all 142 targeted tests on Windows and rootless isolated
Linux (68 chain, 72 node, two executable tests per platform). The exact tested
release artifacts were produced through `tools/build_private.py`; all 183 artifacts
per platform passed local UTF-8/UTF-16 path scans. Formatting, strict workspace
Clippy and all 156 pinned RandomX source checks passed. Unchanged wallet suites
were compiled but not repeated in this validation run.
