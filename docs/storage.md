# Durable storage and crash recovery

`monario_chain::storage::DurableChain` owns a SQLite database and an in-memory
Chain. Open it with an authenticated Config/Root, V6Verifier and a trusted current
time. Its only submission entry point always performs actual RandomX and v6
validation. There is no public method to insert unvalidated events or mutate its
underlying Chain. Tests alone can substitute explicit synthetic validators.

## Atomic acceptance

1. Validate the candidate against its parent branch and construct reversible state
   changes, without modifying the active ledger or accepted-block index.
2. In one SQLite transaction, append the entire block record and update the
   selected tip and record count. Commit with synchronous=FULL in WAL mode.
3. Publish the already-validated changes in memory. No fallible validation or
   external callback follows the database commit.

An error while writing leaves memory unchanged and poisons the handle, including
its read API. Reopen to resolve a possibly ambiguous commit outcome from disk.
This avoids continuing on stale memory after an I/O error. Process death after
commit but before memory publication is recovered by replay. A process dying
before commit leaves no partially acknowledged block/tip update.

The dependency graph pins rusqlite 0.40.2 and libsqlite3-sys 0.38.2 with bundled
SQLite 3.53.2. Runtime versions older than 3.51.3 are refused; that floor includes
the documented WAL-reset correction. The engine uses exclusive locking, so a
second owner fails instead of maintaining an independently stale memory state.
WAL and FULL settings are read back and checked. No SQLite extension loading or
user-provided SQL is exposed. Queries use parameters for data values.

## Disk format and recovery

Application ID MON1 and schema version 1 distinguish this database from foreign
files. A fixed-width hash binds the root ID/time/commitment, chain ID, difficulty,
seed, maturity, time and block/transaction resource rules. Retention capacity is
operational and intentionally excluded so it may be increased during recovery.
Mismatching profiles are rejected before journal-mode changes.
The current fingerprint domain is version 3, including service/archive/payment
state semantics. Earlier development databases are rejected rather than silently
reinterpreted. Checkpoints now include collateral entries, service undo and
historical byte commitments; see service-registry.md. Wallet storage is unchanged.

Each event stores an internal sequential order, block ID, bounded body encoding
and a SHA256d checksum with a storage-specific domain. The storage body is a
144-byte header followed by u32 transaction count and u32-length-prefixed raw
transactions. This is a database encoding, not a new network block codec.
Malformed sizes, hash widths, sequence gaps, mismatched checksums, trailing data,
incorrect record counts and selected-tip disagreement fail closed. Oversized
blobs are suppressed by the SQL projection before Rust copies their contents.

On ordinary `open`, SQLite first performs its own WAL recovery. The engine checks database
integrity, then fully validates every stored event in arrival order. Both active
and side branches are reconstructed. It does not trust serialized UTXOs, cached
chainwork, proof results, undo deltas or note trees. Replay reconstructs UTXOs,
supply, Ironwood balance/frontier, anchors, nullifiers, forks and cumulative work.
The final selected tip and record count must agree with the atomic metadata.
Checksums are corruption checks; they never substitute for consensus validation.

## Authenticated state checkpoints

Aggregate issuance and shielded pool balances are stored as 16-byte little-endian
unsigned values in checkpoint rows. Decoding rejects values beyond the maximum
scheduled issuance; recovery checks the aggregate against the selected height.
The consensus profile distinguishes this encoding from prior development data.

`create_state_checkpoint(SnapshotLimits)` atomically saves the current validated
ledger, chain index and reversible deltas, and returns a `TrustedCheckpoint`.
Save its 32-byte `commitment()` independently of the database, using storage whose
authenticity you control. Recover with `open_with_checkpoint`, the authenticated
Config/Root, verifier, current time, trusted commitment and explicit resource bounds.
`TrustedCheckpoint::from_commitment` accepts an already authenticated commitment;
it does not authenticate a digest fetched from a database or peer. A checksum next
to a forged UTXO set cannot establish consensus validity.

The version-3 checkpoint commitment uses domain-separated SHA256d over the profile,
event count, selected tip, prefix-index digest, entry count, retention floor and
every ordered, typed, length-delimited row. Row 0 is the authenticated history
floor; rows then encode supply, UTXOs, transaction IDs, Ironwood balance/frontier,
nullifiers, anchors, every accepted branch (full header chain, with undo deltas
only for resident nodes), cumulative work and undo state. Decoding checks widths,
canonical flags/field elements/work, bounded scripts and counts, duplicate
entries, trailing bytes and frontier structure.
Structural checks enforce root/parent/height/work relationships, state/undo
continuity, pool/UTXO conservation, subsidy limits and selected-tip agreement.

Fast recovery authenticates the entire snapshot before decoding and authenticates
the exact decoded stream again before publishing state. Row count, individual row
bytes and aggregate bytes are bounded by `SnapshotLimits`. It checks a covering
index of historical sequence/ID/body-digest tuples, then fully validates every
event after the checkpoint, including side branches, RandomX, ASERT and transaction
verification. No public PoW or proof bypass is exposed.

Historical body bytes are not read or rehashed during fast recovery. Nor does it
repeat historical signature/proof checks: the externally trusted commitment
attests to the previously validated state. Ordinary `open` remains the full audit
and recovery path, including body checksums and SQLite quick_check. Fast open
rejects missing, corrupt or mismatched checkpoints; callers may explicitly choose
full replay rather than silently trusting another checkpoint.

Checkpoint rows, manifest and covering index are committed together with WAL/FULL
durability. Different checkpoints remain available, so a caller can keep using an
older trusted commitment after another checkpoint commits. Repeated creation of
identical state atomically refreshes its rows. Resource-limit failures roll back;
SQL failures poison the owner. Retaining all index/undo data preserves reorgs
across checkpoint boundaries. No finality rule or consensus parameter changes.

Recovery work is proportional to the saved state and retained index/undo history,
plus full validation of the tail. It avoids historical transaction/proof replay
and whole-body integrity scans, but is not constant-time or disk-backed ledger
execution. Checkpoint creation also traverses retained state. Checkpoint garbage
collection, schema migrations, production-scale benchmarks and cross-platform
qualification remain future work. A snapshot may cover a chain longer than the
undo window; historical capture still bounds snapshot size.

## Undo eviction and long-running nodes

Accepted block headers, work, archive summaries and shielded state roots are
retained for every height. Undo deltas (`Node.delta`) are retained only for the
most recent `retained_blocks` blocks. After each accepted block, deltas below the
window are dropped; the node keeps accepting new blocks indefinitely instead of
stopping at a fixed block count.

Consequences:

- Reorgs and fork validation that need an evicted delta fail locally with
  `ReorgTooDeep` before any state mutation. Recent reorgs inside the window behave
  exactly as before.
- `block_info` still returns correct parent, height, work and shielded root for
  every accepted block, because the shielded root is stored per node rather than
  derived from undo data.
- Snapshot version 3 serializes each transaction's engine-derived inclusion height,
  each node's shielded root and the producer's retention floor. The complete header
  chain is serialized: headers evicted from memory are read from the verified
  durable index, and undo deltas are emitted only for resident nodes. A restoring
  node rebuilds the full chain, validates it, then re-applies the floor so memory
  matches the authenticated bound. Retained deltas are still structurally verified.
- `transaction_confirmation` keeps its delta cross-check while the block's undo
  data exists; for older blocks it relies on the validated inclusion height and
  header, and callers that need byte proof read the body (which fails clearly if
  pruned).
- Memory still grows with the header index, the UTXO set and the
  transaction-membership set (global transaction-ID uniqueness is consensus). A
  disk-backed header/txid index remains future work.

## Durable header and transaction index

Every accepted block writes an immutable `headers` row and updates `txids` in
the **same** SQLite transaction as the block append and metadata update:

- `headers`: id, parent, height, timestamp, commitment, shielded root, canonical
  cumulative work and archive summary. Every accepted header, including side
  branches, appears exactly once; the provided root is included.
- `txids`: active transaction id -> engine-derived inclusion height **and the
  active containing block id**. A reorg updates this set in the same commit:
  transactions on a newly connected branch are upserted at their new height and
  block, and transactions dropped by the reorg are deleted.
- `index_state`: `(records, tip)` marks the index as consistent with metadata.

This index is **derived and rebuildable**, never a consensus input. On every
open, after replay, it is fully compared with the reconstructed in-memory state;
any missing, extra or modified row triggers a transactional rebuild from validated
state. A crash can therefore never leave a silently wrong index. The cost is one
additional metadata scan at open.

`DurableChain::indexed_header`, `indexed_transaction_height`,
`indexed_transaction_block` and `index_counts` expose it.
`DurableChain::block_info` and `DurableChain::transaction_confirmation` serve
blocks and confirmations from memory **or** the verified index, so deep lookups
no longer depend on the block still being in memory. The node `transaction-get`
path, its RPC `block`/`transaction` methods and wallet transaction status use
these methods. Confirmations cross-check the index against authoritative
in-memory transaction membership and fail closed on disagreement.

This is the substrate for evicting headers and txids from RAM and serving
consensus lookbacks from disk. `DurableChain` still keeps every header and
transaction id in memory (floor 0), but snapshots and the wallet scanner no longer
depend on the in-memory window: snapshots read evicted headers from this index, and
the scanner resolves historical block metadata through
`DurableChain::block_info`. Header eviction remains an explicit, separate decision.
When a floor is set, index verification compares resident rows and leaves
below-floor rows untouched, because they cannot be re-derived without the evicted
window.

## Checkpoint garbage collection

`prune_checkpoints(keep)` deletes all but the newest `keep` state-checkpoint
generations (bound `1..=1024`) and their row sets in one transaction. A deleted
checkpoint can no longer authenticate a restore, so preserve independently any
commitment you may still need. The node CLI exposes this as
`checkpoint-prune --keep N`.

## Bounded history (opt-in)

`Chain::required_history_window()` reports the header depth every consensus
lookback needs: the RandomX seed schedule (`seed_interval + seed_lag + 1`), the
median-time window, the smartnode sampling window
(`PERIOD_BLOCKS + RESPONSE_BLOCKS + 2`) and the undo/reorg window
(`retained_blocks`), with a floor of 12.

`Chain::advance_history_floor(height)` and `Chain::shrink_history()` are explicit
bounded-history building blocks:

- header metadata below the floor is dropped, and `history_floor()` reports it;
- every retained node's skip link is rewritten by walking parent links only, so
  it points at `max(height & (height - 1), floor)` and never at an evicted node
  (the floor block has no skip target);
- `ancestor`, `median_time`, locators, routing and `confirmation_ancestor` fail
  with `HistoryUnavailable` instead of indexing a missing node, and locators end
  at the retained floor rather than the root;
- a finality pin below the floor is refused;
- blocks building on evicted ancestry are rejected.

`DurableChain::enable_bounded_history(window)` is the explicit activation. The
operator selects how many headers stay resident; `window` must be at least
`required_history_window()`, otherwise it fails with `StorageError::HistoryWindow`
and evicts nothing. Activation advances the floor to `height - window` and returns
the number of headers evicted. It is **not persisted**: re-apply it on every start,
and call it before serving lookups. The node CLI exposes it as the optional
manifest integer `history_blocks`, applied only to `run`/`mine` after any finality
policy is installed. Re-applying it is idempotent; a later, smaller window may
evict more, but the floor never moves back down. It refuses to pass a configured
finality pin or shipped anchor (`Error::Finality`): otherwise the pin would become
unresolvable and every later best-chain transition would be rejected.

Once enabled, the window is **maintained as the selected tip advances**: each
accepted block recomputes `tip - window` and evicts only the newly excluded
headers. Maintenance is clamped to any configured pin/anchor, so eviction stops
at the pinned height instead of making it unresolvable; the effective window can
therefore grow to `tip - pin`. Maintenance never fails a submission — the block is
already committed, so retaining more headers is the safe outcome.

Activation changes memory use, not consensus:

- every accepted header and transaction id stays in the durable index, so
  `DurableChain::block_info` and `DurableChain::transaction_confirmation` still
  answer deep queries;
- stored block bodies remain readable while they are not pruned (`stored_block`
  accepts an id that is resident **or** present in the verified index);
- the peer-sync "already known" skip uses the durable index, so evicted headers
  do not cause redundant downloads;
- a reorg, a locator, or a block whose parent is below the floor still fails closed
  with `HistoryUnavailable` / `ReorgTooDeep`; the selected branch cannot reorg
  below the floor;
- restarting without a checkpoint fully replays and then re-evicts; restarting from
  a checkpoint written by a bounded node restores that floor directly.

Consequences for consumers:

- a wallet scanner whose cursor is still retained resumes normally; one whose
  cursor fell below the source floor returns `wallet_scan::Error::SourceHistory`
  (surfaced by the wallet CLI as `ScanHistory`) instead of a stale balance. There
  is no per-height wallet state, so the only recovery is a scan against a source
  that retains the history;
- offline one-shot commands (`archive-audit`, `blocks-export`, `transaction-get`)
  in the bundled CLI are never bounded; a library caller that bounds first must
  expect deep ancestry lookups to fail closed.

When a floor is set, headers below it are serialized from the local `headers`
rows rather than from memory, because they were evicted. Those rows are written
at append time from validated state and are structurally re-validated on restore
(parent/height/work continuity, archive bounds, tip residency), but a checkpoint
created over an already-tampered local database can only be as good as that
database. Protect the store the same way you protect the trusted commitment.

## Block body pruning

`prune_below(height, keep, limits)` durably removes block **bodies** strictly below
`height`. It does not change headers, block identities, digests, consensus rules,
chainwork, finality policy or reorg rules. It is opt-in and explicit; nothing prunes
automatically.

1. Reject `height == 0`, `keep == 0`, `height > tip - keep`, a decreasing boundary
   after an earlier prune, or a boundary above a configured finality pin/anchor.
2. Commit a normal authenticated state snapshot at the current tip (the same
   `create_state_checkpoint` format). Bodies are still intact at this point.
3. In **one** transaction, replace each affected body with a zero-length blob,
   retaining the row's sequence, ID and digest (so the snapshot prefix index stays
   verifiable), and record `pruned_below`, the boundary block ID and the snapshot
   commitment in a dedicated `pruning` table. Blanking and the marker therefore
   commit together; one cannot exist without the other. There is no schema-version
   bump.

Pruning is recoverable at every step. A crash before the snapshot leaves an
unpruned database. A crash after the snapshot but before the marker leaves the
snapshot cached and every body present, so full replay still works. A committed
prune always has a snapshot covering the pruned prefix.

A pruned database **cannot** be rebuilt by ordinary full replay. `open` returns
`StorageError::CheckpointRequired`; the operator must pass the snapshot commitment
emitted by `prune` to `open_with_checkpoint`. Replay then starts after the snapshot
and every remaining body is validated. If a body must be read below the boundary,
`stored_block`/`authenticated_block_bytes` return `StorageError::Pruned` rather
than a misleading corruption error. `transaction-get`, `archive-audit` and
smartnode proof sampling therefore fail clearly for pruned heights.

A pruned node treats the boundary as a local operational floor: it refuses to
accept a block whose parent branch does not contain the retained boundary block.
Reorgs that fork above the boundary remain valid and survive restart; a reorg that
would drop the boundary is rejected locally with `Pruned`. This is **not** a
consensus rule, **not** finality, and **not** 51% protection. A miner following a
different chainwork rule is unaffected; another node without pruning still follows
the heavier branch.

Pruning does not reduce the in-memory header index. Undo deltas are separately
bounded by `retained_blocks`; headers, work, archive summaries and shielded roots
are retained so the node keeps following the chain. Pruning frees historical disk
bodies only. Serve recent history from
a node whose `keep` window covers the smartnode sampling period
(`PERIOD_BLOCKS` plus `RESPONSE_BLOCKS`); otherwise proof sampling fails with a
clear error.

## Operational scope

Use a local filesystem and one owner. Keep SQLite's database/WAL files together;
never manually remove or truncate the WAL. `checkpoint()` requests a SQLite WAL
checkpoint, separately from `create_state_checkpoint`, and reports errors/busy status. For a file copy, checkpoint and close
the owner first; live backup tooling is not exposed by this API. Schema versions
are rejected rather than automatically migrated or repaired. Preserve the
original files on corruption and investigate; there is no silent tail discard.

FULL synchronization depends on correct OS/filesystem/device flush behavior.
The tests exercise abrupt process exit, not physical power removal or defective
storage hardware. A malicious filesystem owner can replace a database and its
public checksums. A trusted checkpoint authenticates its saved state, but does not
prove that a later tail has not been rolled back. It does not replace independent
tip/backup freshness tracking or protect against dishonest storage flushes.

## Tests

- Restart after a heavier fork reproduces tip, work, supply and retained side forks.
- Shielded balance, frontier, nullifiers and anchors survive replay; a subsequent
  reorg reverses them and survives another reopen.
- Aborted SQL insertion leaves memory unchanged and poisons the owner.
- A second simultaneous owner is refused.
- Wrong chain profile, corrupted bodies and truncation fail closed.
- A changed commitment with recomputed checksums/metadata still fails consensus.
- A child process exits without destructors immediately before or after COMMIT;
  reopening produces the precommit or postcommit state, respectively.
- Authenticated recovery restores every encoded field without prefix verification;
  all tail events are validated, and reorgs cross the saved boundary correctly.
- A 512-block synthetic chain restores without historical transaction/PoW checks;
  the prefix query is verified to use a covering index.
- Corrupt/deleted/oversized rows, changed manifests and prefix indexes, unknown
  commitments, profile mismatches, decoding faults and restore limits fail closed.
- A child process that exits immediately after the prune snapshot commit leaves
  every body present, no marker and a normally replayable database; a completed
  prune from that child can only be reopened with the emitted checkpoint, reports
  `Pruned` below the boundary and still serves retained bodies.
- Pruning rejects invalid/retreating boundaries and boundaries above a finality
  pin, accepts reorgs above the retained boundary across restart and refuses
  branch transitions that would drop it.
- The header/txid index follows a reorg (abandoned txs disappear, connected txs
  appear at their heights) and is rebuilt exactly after deliberate tampering.
- Checkpoint GC keeps the newest generations, rejects invalid `keep`, and makes
  removed commitments unable to restore.
- Independent conservation/undo checks reject inflated or inconsistent state.
- Checkpoint SQL failures and process death before/after checkpoint COMMIT preserve
  the older checkpoint; full replay remains usable when only cache rows are damaged.

The child helper exists only in private tests. It never searches nonces, creates
genesis, launches services or generates user wallet material.

References: [SQLite WAL](https://www.sqlite.org/wal.html),
[SQLite synchronous](https://www.sqlite.org/pragma.html#pragma_synchronous).
