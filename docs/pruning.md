# Block body pruning

Pruning is an explicit, opt-in, offline node operation. It removes historical
**block bodies** while retaining headers, block identities and body digests,
validated state and the ability to validate new blocks. It changes no consensus
rule: chainwork, reorg selection, emission, maturity, service accounting and
finality policy are unchanged. It creates no genesis block and opens no network.

## Command

```sh
monario-node prune \
  --directory DIR --profile HEX --password-stdin \
  --manifest NAME.json --below HEIGHT --keep-blocks N \
  [--checkpoint TRUSTED_HEX]
```

The receipt on stdout includes:

```json
{
  "operation": "prune",
  "pruned_below": "…",
  "retained_from": "…",
  "prune_id": "…",
  "removed": "…",
  "validated_tip": "…",
  "height": "…",
  "chain_checkpoint": "…",
  "reopen_requires_checkpoint": true,
  "finality_guarantee": false,
  "network_started": false
}
```

Preserve `chain_checkpoint` independently (for example in the same place you
already keep `checkpoint-create` commitments). Every later open of that database
must pass it as `--checkpoint`.

## Rules

- `--below` must be at least `1` and at most `tip − keep-blocks`.
- `--keep-blocks` must be at least `1`. Choose a window that covers the smartnode
  sampling period (`PERIOD_BLOCKS` + `RESPONSE_BLOCKS`) plus operational margin;
  otherwise service proof sampling fails with a clear `Pruned` error.
- The boundary is monotonic: it cannot move backwards after an earlier prune.
- The boundary may not exceed a configured finality pin/anchor height. Pinned
  blocks and everything above them keep their bodies. The pin is not persisted
  with the database, so pass the same `--finality-pin NAME.json` to `prune` when
  you want that guard applied to this invocation.

## Recovery model

The database first commits a normal authenticated state snapshot at the current
tip, then blanks the selected body blobs **and** records the boundary plus
snapshot commitment in a single transaction. Either step alone is recoverable:

| Crash point | Result |
|---|---|
| Before the snapshot commits | No prune; full replay still works |
| After snapshot, before the atomic blank+marker commit | Snapshot cached, every body intact; full replay still works |
| After the atomic commit | Snapshot covers the pruned prefix; replay validates the tail |

Blanking and the marker cannot diverge: there is no state in which bodies are
gone but the database still claims to be unpruned.

Because ordinary full replay re-reads every body, a pruned database **requires**
an externally trusted checkpoint:

- `open` without `--checkpoint` returns `CheckpointRequired` — it never falls
  back to trusting a checksum stored next to the data.
- Replay starts after the snapshot and fully validates every remaining body,
  including PoW, ASERT, transactions and service records.
- Reading a pruned body (`stored_block`, `authenticated_block_bytes`,
  `transaction-get`, `archive-audit`, smartnode proof sampling) returns
  `StorageError::Pruned` instead of a misleading corruption error.

## Reorgs

A pruned node refuses to accept a block whose parent branch does not contain the
retained boundary block. Reorgs that fork **above** the boundary remain valid,
survive restart and keep the boundary on the selected branch. A reorg that would
drop the boundary is rejected locally with `Pruned`.

This is a local operational rule, not consensus and not finality. It is **not**
51% protection: a majority miner can still build a heavier branch, another node
without pruning still follows it, and this node would fail closed rather than
silently re-sync a pruned prefix. To follow such a retreating chain, resync or
restore the missing bodies from a peer that retains them.

## Limits

- Pruning frees historical body bytes on disk. It does **not** shrink the
  in-memory header index or the transaction-membership set.
- Checkpoint rows are retained so a trusted snapshot can always be restored.
  Checkpoint garbage collection is not implemented.
- Pruning is not a substitute for an independent audit, backups or a trusted
  pre-incident baseline. No 51% protection is claimed.
